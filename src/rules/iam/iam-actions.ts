import type { SparedKind } from "../../normalise/every-resource.js";

// The IAM actions by the kind of resource AWS lists for each in v1.5 of its service reference (iam.json). One on several
// kinds is under each of them.
const iam = (names: string): readonly string[] => names.split(" ").map((name) => `iam:${name}`);
const ON_SEVERAL = "GetContextKeysForPrincipalPolicy ListPoliciesGrantingServiceAccess SimulatePrincipalPolicy";
const LAST_ACCESSED = "GenerateServiceLastAccessedDetails";

export const IAM_ACTIONS: ReadonlyMap<SparedKind, readonly string[]> = new Map<SparedKind, readonly string[]>([
  [
    "iam:role",
    iam(
      `${ON_SEVERAL} ${LAST_ACCESSED} AttachRolePolicy CreateRole CreateServiceLinkedRole DeleteRole DeleteRolePermissionsBoundary DeleteRolePolicy DeleteServiceLinkedRole DetachRolePolicy GetRole GetRolePolicy GetServiceLinkedRoleDeletionStatus ListAttachedRolePolicies ListInstanceProfilesForRole ListRolePolicies ListRoleTags PassRole PutRolePermissionsBoundary PutRolePolicy TagRole UntagRole UpdateAssumeRolePolicy UpdateRole UpdateRoleDescription`,
    ),
  ],
  [
    "iam:user",
    iam(
      `${ON_SEVERAL} ${LAST_ACCESSED} AttachUserPolicy ChangePassword CreateAccessKey CreateLoginProfile CreateServiceSpecificCredential CreateUser DeactivateMFADevice DeleteAccessKey DeleteLoginProfile DeleteSSHPublicKey DeleteServiceSpecificCredential DeleteSigningCertificate DeleteUser DeleteUserPermissionsBoundary DeleteUserPolicy DetachUserPolicy EnableMFADevice GetAccessKeyLastUsed GetLoginProfile GetMFADevice GetSSHPublicKey GetUser GetUserPolicy ListAccessKeys ListAttachedUserPolicies ListGroupsForUser ListMFADevices ListSSHPublicKeys ListServiceSpecificCredentials ListSigningCertificates ListUserPolicies ListUserTags PutUserPermissionsBoundary PutUserPolicy ResetServiceSpecificCredential ResyncMFADevice TagUser UntagUser UpdateAccessKey UpdateLoginProfile UpdateSSHPublicKey UpdateServiceSpecificCredential UpdateSigningCertificate UpdateUser UploadSSHPublicKey UploadSigningCertificate`,
    ),
  ],
  [
    "iam:group",
    iam(
      `${ON_SEVERAL} ${LAST_ACCESSED} AddUserToGroup AttachGroupPolicy CreateGroup DeleteGroup DeleteGroupPolicy DetachGroupPolicy GetGroup GetGroupPolicy ListAttachedGroupPolicies ListGroupPolicies PutGroupPolicy RemoveUserFromGroup UpdateGroup`,
    ),
  ],
  [
    "iam:policy",
    iam(
      `${LAST_ACCESSED} CreatePolicy CreatePolicyVersion DeletePolicy DeletePolicyVersion GetPolicy GetPolicyVersion ListEntitiesForPolicy ListPolicyTags ListPolicyVersions SetDefaultPolicyVersion TagPolicy UntagPolicy`,
    ),
  ],
  [
    "iam:instance-profile",
    iam(
      "AddRoleToInstanceProfile CreateInstanceProfile DeleteInstanceProfile GetInstanceProfile ListInstanceProfileTags RemoveRoleFromInstanceProfile TagInstanceProfile UntagInstanceProfile",
    ),
  ],
  ["iam:mfa", iam("CreateVirtualMFADevice DeleteVirtualMFADevice ListMFADeviceTags TagMFADevice UntagMFADevice")],
  ["iam:sms-mfa", iam("DeleteVirtualMFADevice")],
  [
    "iam:oidc-provider",
    iam(
      "AddClientIDToOpenIDConnectProvider CreateOpenIDConnectProvider DeleteOpenIDConnectProvider GetOpenIDConnectProvider ListOpenIDConnectProviderTags RemoveClientIDFromOpenIDConnectProvider TagOpenIDConnectProvider UntagOpenIDConnectProvider UpdateOpenIDConnectProvider UpdateOpenIDConnectProviderThumbprint",
    ),
  ],
  [
    "iam:saml-provider",
    iam(
      "CreateSAMLProvider DeleteSAMLProvider GetSAMLProvider ListSAMLProviderTags TagSAMLProvider UntagSAMLProvider UpdateSAMLProvider",
    ),
  ],
  [
    "iam:server-certificate",
    iam(
      "DeleteServerCertificate GetServerCertificate ListServerCertificateTags TagServerCertificate UntagServerCertificate UpdateServerCertificate UploadServerCertificate",
    ),
  ],
]);

// Those on no resource, which AWS judges against `*`, and those on a kind the records say nothing of.
export const IAM_ACTIONS_ELSEWHERE: readonly string[] = iam(
  "CreateAccountAlias DeleteAccountAlias DeleteAccountPasswordPolicy DeleteCloudFrontPublicKey DisableOrganizationLevelResources DisableOrganizationsRootCredentialsManagement DisableOrganizationsRootSessions DisableOutboundWebIdentityFederation EnableOrganizationLevelResources EnableOrganizationsRootCredentialsManagement EnableOrganizationsRootSessions EnableOutboundWebIdentityFederation GenerateCredentialReport GetAccountAuthorizationDetails GetAccountEmailAddress GetAccountName GetAccountPasswordPolicy GetAccountProperties GetAccountSummary GetCloudFrontPublicKey GetContextKeysForCustomPolicy GetCredentialReport GetOrganizationsAccessReport GetOutboundWebIdentityFederationInfo GetRequestAuthorizationDetails GetRequestAuthorizationPolicy GetServiceLastAccessedDetails GetServiceLastAccessedDetailsWithEntities ListAccountAliases ListCloudFrontPublicKeys ListDelegationRequests ListGroups ListInstanceProfiles ListOpenIDConnectProviders ListOrganizationsFeatures ListPolicies ListRoles ListSAMLProviders ListSTSRegionalEndpointsStatus ListServerCertificates ListUsers ListVirtualMFADevices ListWorkloadIdentityProviders PutAccountProperties SetSTSRegionalEndpointStatus SetSecurityTokenServicePreferences SimulateCustomPolicy TestRequestAuthorizationPolicies UpdateAccountEmailAddress UpdateAccountName UpdateAccountPasswordPolicy UpdateCloudFrontPublicKey UploadCloudFrontPublicKey GenerateOrganizationsAccessReport AcceptDelegationRequest AssociateDelegationRequest CreateDelegationRequest GetDelegationRequest GetHumanReadableSummary RejectDelegationRequest SendDelegationToken UpdateDelegationRequest GetRoleTemplateVersion AssociateWorkloadIdentityTemplate CreateWorkloadIdentityProvider CreateWorkloadIdentityProviderOutboundSigner DeleteWorkloadIdentityProvider DeleteWorkloadIdentityProviderOutboundSigner DeleteWorkloadIdentityProviderResourcePolicy DisableWorkloadIdentityProviderOutboundSigner DisassociateWorkloadIdentityTemplate EnableWorkloadIdentityProviderOutboundSigner GetWorkloadIdentityProvider GetWorkloadIdentityProviderDeletionStatus GetWorkloadIdentityProviderResourcePolicy ListWorkloadIdentityProviderOutboundSigners ListWorkloadIdentityProviderTags ListWorkloadIdentityTemplates PutWorkloadIdentityProviderResourcePolicy TagWorkloadIdentityProvider UntagWorkloadIdentityProvider UpdateWorkloadIdentityProviderOutboundSigner CreateWorkloadIdentityTemplate DeleteWorkloadIdentityTemplate DeleteWorkloadIdentityTemplateAttestationPolicy GetWorkloadIdentityTemplate GetWorkloadIdentityTemplateAttestationPolicy ListWorkloadIdentityTemplateTags PassWorkloadIdentityTemplate PutWorkloadIdentityTemplateAttestationPolicy TagWorkloadIdentityTemplate UntagWorkloadIdentityTemplate",
);
