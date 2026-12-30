// The AWS accounts that write load balancer access logs in the Regions opened before August 2022, by Region, as the
// Elastic Load Balancing guide lists them. A bucket that receives those logs names its Region's account as a principal.
// The list is closed: AWS writes logs through its log delivery service in every later Region.
export const ELB_LOG_ACCOUNTS: Readonly<Record<string, string>> = {
  "af-south-1": "098369216593",
  "ap-east-1": "754344448648",
  "ap-northeast-1": "582318560864",
  "ap-northeast-2": "600734575887",
  "ap-northeast-3": "383597477331",
  "ap-south-1": "718504428378",
  "ap-southeast-1": "114774131450",
  "ap-southeast-2": "783225319266",
  "ap-southeast-3": "589379963580",
  "ca-central-1": "985666609251",
  "eu-central-1": "054676820928",
  "eu-north-1": "897822967062",
  "eu-south-1": "635631232127",
  "eu-west-1": "156460612806",
  "eu-west-2": "652711504416",
  "eu-west-3": "009996457667",
  "me-south-1": "076674570225",
  "sa-east-1": "507241528517",
  "us-east-1": "127311923021",
  "us-east-2": "033677994240",
  "us-gov-east-1": "190560391635",
  "us-gov-west-1": "048591011584",
  "us-west-1": "027434742980",
  "us-west-2": "797873946194",
};

// A load balancer logs only to a bucket in its own Region, so the account counts where the bucket is and nowhere else.
export const isElbLogAccount = (id: string, region: string | undefined): boolean =>
  region !== undefined && Object.hasOwn(ELB_LOG_ACCOUNTS, region) && ELB_LOG_ACCOUNTS[region] === id;
