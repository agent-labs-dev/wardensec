import { coverageSurfaces } from "../pq/coverage.js";
import { escHtml } from "./html-escape.js";

const guidance: Readonly<Record<string, string>> = {
  "01": "For an unmanaged HTTPS listener, copy its ARN and current policy into Defend’s listener policy form. Check each client against both policies and confirm healthy HTTP targets. For a controller-managed listener, change the policy in its owning configuration.",
  "02": "For an unmanaged TLS listener, copy its ARN and current policy into Defend’s listener policy form. Check each client against both policies and confirm healthy TCP targets. For TCP passthrough, change the policy at the TLS terminator.",
  "03": "Create an Application HTTPS or Network TLS listener, attach a compatible certificate, test each route and client, then move traffic while retaining the old listener for rollback.",
  "04": "List all target groups on the load balancer. For encrypted targets, check the policy the frontend induces on the backend, test client groups and target health, then verify again after the change.",
  "05": "Request or import a compatible certificate, attach it alongside the existing certificates, test each SNI name and trust chain, then retire the old certificate.",
  "06": "Read the full distribution configuration and its ETag. With a compatible custom certificate, test every alias and client against TLSv1.3_2025. Update only the viewer minimum with the current ETag, wait for deployment, then check each alias. Use a fresh ETag to restore the old value.",
  "07": "Test TLS to each origin, including failover and private origins. Set the applicable custom origin protocol policy to HTTPS only, wait for deployment, and check origin health and requests through every affected behavior.",
  "08": "Read the REST endpoint type, access mode and stage deployments. Check whether SecurityPolicy_TLS13_1_2_FIPS_PFS_PQ_2025_09 is supported for that endpoint type. Test it with the current access mode, redeploy affected stages, then check authorization and calls on the default and custom endpoints.",
  "09": "Read the custom domain’s endpoint type, access mode, mappings and trust store. Test the proposed policy with those settings intact, change only the security policy, wait for the domain to become available and test every mapping.",
  "10": "Keep the documented TLS 1.2 setting. If you need a selectable post-quantum policy, test a supported TLS terminator and move compatible clients to it.",
  "11": "Request a compatible P-384 certificate or import the required compatible RSA certificate. Update subscribers, check renewal and the full chain, then retire the old certificate.",
  "12": "Create a compatible post-quantum private CA, issue compatible credentials and distribute its trust anchor. Test both chains during overlap before removing the old anchor.",
  "13": "Create a separate ML-DSA signing key with parameter set 87. Publish its public key to verifiers, test the signature envelope and track older signatures until their verification keys can retire.",
  "14": "Create a separate ML-KEM-1024 encapsulation key. Update the protocol to use encapsulation with authenticated symmetric encryption and test decapsulation before moving traffic.",
  "15": "Review the endpoint’s public and private access flags and allowed networks. Restrict exposure where feasible and track the managed CA separately from handshake evidence.",
  "16": "Find the owning ingress or class, update its TLS policy in the declaration, roll it out and verify the effective listener setting and traffic. Review other users before editing a shared class.",
  "17": "Check policy annotation support for the exact controller and version. Change the owning service, wait for reconciliation and verify the effective listener and every client class.",
  "18": "Identify the terminating controller and its active certificate. Upgrade to a compatible controller, install the separately issued certificate, verify client trust and test representative routes.",
  "19": "Inventory authorized keys on the guests that use the launch key. Rotate those keys with an independent sign-in path and separately test the SSH key-exchange policy.",
  "20": "Verify the short-lived login path on the guest. Upgrade and test guest SSH key exchange separately from the Instance Connect key.",
  "21": "Create a compatible CA and trust anchor, issue client credentials and test the signing helper and role mapping. Overlap both anchors before retiring the old one.",
  "22": "Keep an independent management path. Test peer support for the proposed IKE and child-SA groups, change and verify one tunnel, then repeat on its peer tunnel.",
  "23": "Record the current SFTP server policy. Check support for TransferSecurityPolicy-FIPS-2025-03. Test both policies with approved SSH clients and file sessions, then update only the security policy on a supported SFTP server, then test connectivity and transfers again.",
  "24": "Check the dedicated connector’s supported security policies. Test the proposed KEX and host keys on a controlled remote server before updating the connector.",
  "25": "Upgrade the storage client, test it against a supported service endpoint and confirm the negotiated group from client evidence. Keep bucket access and transport policies separate.",
  "26": "Test an updated client against a supported key-service endpoint and confirm the negotiated group from client evidence. Evaluate the key’s cryptographic purpose separately.",
  "27": "Test an updated client against a supported secrets endpoint. Verify negotiation from permitted transport evidence without recording the returned secret.",
  "28": "For each endpoint, verify whether the service publishes support. Exercise a compatible client and collect negotiation evidence separately from the service’s key or certificate.",
  "29": "Check the platform’s supported signing algorithms. Verify a new profile independently on each reader before relying on it, and retain old verification keys for existing artifacts.",
  "30": "Prepare compatible identity-provider signing keys and import the new trust material. Verify logins during overlap and only then remove old trust.",
  "31": "On a compatible database version, test the proposed TLS group and forced SSL in a separate parameter group. Check each driver and replica before applying it to production.",
  "32": "Record the domain’s current TLS policy. Test the proposed policy and its exact reverse on an equivalent domain, check clients and health, then schedule the production change.",
  "33": "For compatible devices, test the TLS 1.3 profile on a separate domain. Stage compatible credentials and verify client authentication before moving devices.",
  "34": "Read engine, parameter-group and CA settings. Test a compatible TLS policy and trust chain with every driver, then stage the new parameter group or CA with the old configuration available.",
  "35": "Verify required SSL and the served chain with the relevant database driver. Stage the new domain or certificate and test access before moving production traffic.",
  "36": "List client protocol and certificate requirements. Test the engine’s transit-encryption migration mode with compatible clients and require encryption only after those clients are ready.",
  "37": "Inventory public and private endpoints independently. Test the proposed client-facing policy and any inter-node encryption changes separately before moving workloads.",
  "38": "Read client-to-broker and broker-to-broker encryption separately. Test compatible client authentication and encrypted traffic on an equivalent cluster before moving producers and consumers.",
  "39": "Read the managed endpoint profiles and custom domain certificates. Where the transport profile is fixed, test a supported TLS terminator with every client before rerouting traffic.",
  "40": "Read the identity domain’s TLS policy and certificate. Stage a supported custom domain policy, test authentication redirects and callbacks, then move clients.",
  "41": "Map each domain to its device population and trust anchors. Stage compatible credentials and test authentication and traffic before moving affected devices.",
  "42": "Identify the downstream TLS terminator from the listener and endpoint group. Test and update TLS at that terminator, then verify through the accelerator.",
  "43": "Record the server chain and client trust. Stage a compatible certificate, test a separate VPN connection and distribute any new anchors before switching users.",
  "44": "Read link encryption and the provider’s supported profile. Coordinate both ends, verify encrypted traffic on a test link and retain the existing path during cutover.",
  "45": "Verify package and image signing and the consuming readers. Publish a parallel signed artifact, verify installation without changing existing digests, then move trusted consumers.",
  "46": "Locate the TLS terminator for each function URL. Separately stage the executable signing configuration and test deployment before enforcing it.",
  "47": "Record the configured encryption and existing object or volume key references. Change future-write settings only after reader tests and use a separate verified copy process for existing data.",
  "48": "Inventory the secret’s wrapping key and consumers. Test access with a compatible replacement key, preserve old versions and verify each consumer before retiring access to the old key.",
  "49": "Find each credential’s real consumer, test and overlap replacement keys or certificates, verify access and then remove the old credential.",
  "50": "Read cluster roots and service identity issuers. Stage compatible trust in relying services and verify token and certificate paths separately.",
  "51": "Locate the owning issuer and certificate declaration. Stage a compatible signing profile and overlap roots, then roll out and test affected workloads.",
  "52": "Verify TLS termination and listener type. Stage a compatible certificate on the service and test client trust before replacing the old certificate.",
  "53": "Read the effective certificate and external trust chain. Stage and verify a compatible replacement before switching the private application endpoint.",
  "54": "Review the named client path and encryption settings. Keep the managed key-exchange capability unknown and verify the documented storage or client migration separately.",
  "55": "Inventory key purposes with the authorized HSM operator. Test a compatible migration and key lifecycle in a separate cluster before retiring any key.",
  "56": "Identify the service discovery TLS issuer, key and consumer set. Stage a compatible service and issuer, verify client trust and then move traffic.",
  "57": "Check renewal eligibility and the certificate’s active attachments. Renew or reissue before expiry, verify overlapping trust and test new connections before removing the old certificate.",
  "58": "Read backup and storage key references. Test future writes and a restore with the new key, copy existing data separately and keep the old key until every required recovery path is verified.",
};

export function postQuantumRemedies() {
  return coverageSurfaces.map((surface) => ({
    surface,
    draftable: surface.id === "01" || surface.id === "02",
    steps: guidance[surface.id],
  }));
}

export function renderPostQuantumRemedies(): string {
  return `<details><summary>Remedies by surface</summary><dl>${postQuantumRemedies()
    .map(
      ({ surface, draftable, steps }) =>
        `<dt>${escHtml(surface.surface)}</dt><dd><strong>${draftable ? "Signed plan after pre-checks" : surface.remedy === "none-yet" ? "No documented setting" : "Guided change"}.</strong> ${escHtml(steps ?? "Verify provider support and affected clients before changing this surface.")}</dd>`,
    )
    .join("")}</dl></details>`;
}
