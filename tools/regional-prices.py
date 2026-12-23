#!/usr/bin/env python3
"""Refresh the commercial on-demand schedule by hand before a release cut."""
import concurrent.futures
import datetime
import json
import os
import pathlib
import stat
import re
import time
import urllib.error
import urllib.request

BASE = "https://pricing.us-east-1.amazonaws.com/offers/v1.0/aws"
REGION = re.compile(r"(?:af|ap|ca|eu|il|me|mx|sa|us)-[a-z]+-[0-9]")
EMBEDDED_NODE_TYPE = json.loads((pathlib.Path(__file__).resolve().parents[1] / "src/model/embedded-node.json").read_text())["instanceType"]
RATES = {
    "AmazonEC2": {
        "nodeHour": (f"BoxUsage:{EMBEDDED_NODE_TYPE}", {"operation": "RunInstances", "tenancy": "Shared", "capacitystatus": "Used"}),
        "gp3GibMonth": "EBS:VolumeUsage.gp3",
        "natGatewayHour": "NatGateway-Hours",
        "natGatewayPerGb": "NatGateway-Bytes",
    },
    "AmazonVPC": {
        "interfaceEndpointHourPerAz": "VpcEndpoint-Hours",
        "interfaceEndpointPerGb": "VpcEndpoint-Bytes",
        "publicIpv4Hour": "PublicIPv4:InUseAddress",
    },
    "AmazonECS": {"fargateVcpuHour": "Fargate-vCPU-Hours:perCPU", "fargateGibHour": "Fargate-GB-Hours"},
    "AWSELB": {"albHour": ("LoadBalancerUsage", {"operation": "LoadBalancing:Application", "groupDescription": "LoadBalancer hourly usage by Application Load Balancer"})},
    "awskms": {"kmsKeyMonth": "KMS-Keys"},
    "AWSSecretsManager": {
        "secretMonth": (("AWSSecretsManager-Secret", "AWSSecretsManager-Secrets"), {"group": "AWSSecretsManager-Secret"}),
    },
    "AmazonCloudWatch": {
        "alarmMonth": "CW:AlarmMonitorUsage",
        "customMetricMonth": "CW:MetricMonitorUsage",
        "logsPerGb": "DataProcessing-Bytes",
    },
    "awswaf": {"wafWebAclMonth": "WebACLV2", "wafRuleMonth": "RuleV2", "wafPerRequest": "RequestV2-Tier0"},
    "AWSIAMAccessAnalyzer": {"unusedAccessPrincipalMonth": "AccessFinding-Monitored-IAM-Resources"},
    "AmazonRoute53": {"hostedZoneMonth": "HostedZone"},
}

class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None

def load(path):
    opener = urllib.request.build_opener(NoRedirect)
    for attempt in range(3):
        try:
            with opener.open(BASE + path, timeout=120) as response:
                if not response.url.startswith(BASE + "/"):
                    raise ValueError("unexpected offer origin")
                return json.load(response)
        except (OSError, ValueError):
            if attempt == 2:
                raise
            time.sleep(2 ** attempt)

def select(offer, selectors, region):
    result = {}
    for key, selector in selectors.items():
        usage, attrs = (selector, {}) if isinstance(selector, str) else selector
        values = set()
        for sku, product in offer["products"].items():
            data = product["attributes"]
            name = data.get("usagetype", "")
            if name.startswith(("Global-", "Outposts-", "Global:")) or product.get("productFamily") == "Bundle":
                continue
            aliases = (usage,) if isinstance(usage, str) else usage
            if not any(
                name == alias or (
                    name.endswith("-" + alias)
                    and re.fullmatch(r"[A-Z0-9]+|[a-z]+-[a-z]+-[0-9]", name[:-len(alias)-1])
                )
                for alias in aliases
            ):
                continue
            if not all(data.get(k) == v for k, v in attrs.items()):
                continue
            for term in offer["terms"]["OnDemand"].get(sku, {}).values():
                for dimension in term["priceDimensions"].values():
                    if dimension["beginRange"] == "0" and dimension["pricePerUnit"].get("USD") is not None:
                        values.add(float(dimension["pricePerUnit"]["USD"]))
        if len(values) > 1:
            raise ValueError(f"{region} {key}: ambiguous prices {sorted(values)}")
        result[key] = next(iter(values), None)
    return result

def read_service(service):
    return load(f"/{service}/current/region_index.json")["regions"]

def main():
    index = {service: read_service(service) for service in RATES if service != "AmazonRoute53"}
    regions = {region: {} for region in sorted(index["AmazonEC2"]) if REGION.fullmatch(region)}
    global_rates = select(load("/AmazonRoute53/current/index.json"), RATES["AmazonRoute53"], "global")
    global_rates.update(select(load("/AmazonCloudWatch/current/index.json"), {"dashboardMonth": "DashboardsUsageHour-Basic"}, "global"))
    def extract(job):
        service, region = job
        entry = index[service].get(region)
        rates = RATES[service]
        if entry is None:
            return region, dict.fromkeys(rates)
        url = entry["currentVersionUrl"]
        if not url.startswith("/offers/v1.0/aws/" + service + "/"):
            raise ValueError("unexpected regional offer path")
        return region, select(load(url.removeprefix("/offers/v1.0/aws")), rates, region)
    for services, workers in [([key for key in index if key != "AmazonEC2"], 12), (["AmazonEC2"], 3)]:
        with concurrent.futures.ThreadPoolExecutor(workers) as pool:
            for region, rates in pool.map(extract, ((service, region) for service in services for region in regions)):
                regions[region].update(rates)
    for rates in regions.values():
        rates.update(global_rates)
    day = datetime.datetime.now(datetime.timezone.utc).date().isoformat()
    path = pathlib.Path(__file__).resolve().parents[1] / "src/footprint/regional-prices.generated.json"
    document = json.dumps({"generatedOn": day, "regions": regions, "embeddedNodeType": EMBEDDED_NODE_TYPE}, indent=2, sort_keys=True)
    if path.parent.resolve() != path.parent:
        raise ValueError("unexpected schedule directory")
    fd = os.open(path, os.O_WRONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, "w", encoding="utf-8") as output:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
            raise ValueError("expected a regular schedule file with one link")
        output.truncate(0)
        output.write(re.sub(r"(?<=\de[-+])0+(?=\d)", "", document) + "\n")

if __name__ == "__main__":
    main()
