export const originWriteCopy = (prOnly: string) => ({
  "V-037::CDN origin bucket accepts writes from outside the environment": {
    label: "someone outside your accounts can write to a CDN origin bucket",
    what: "A bucket policy statement authorizes a write action for public callers or a principal outside your accounts.",
    why: "Whoever can write the bucket decides what every visitor runs.",
    fix: "Remove the write statement from the bucket policy, or narrow it to your organization or your build role, in the code that owns the bucket policy.",
    agent: `Find the bucket policy in the infrastructure code from the cited record and remove the write statement for the outside principal, or narrow it to the organization or the build role. Name the principal in the pull request. ${prOnly}`,
  },
  "V-037::CDN origin bucket policy contains a write Allow and an explicit Deny": {
    label: "a CDN origin policy contains both an Allow for writes and a Deny",
    what: "The policy contains a write Allow. An explicit Deny takes precedence for the principals, resources and actions it matches.",
    why: "Any object writes the policy permits can change content served by the distribution.",
    fix: "Compare the resources, principals, actions and conditions of both statements to determine which writes the policy permits.",
    agent: `Identify which writes the Deny covers before proposing a policy change. ${prOnly}`,
  },
  "V-037::CDN origin bucket could accept writes from outside the environment": {
    label: "a CDN origin policy may allow writes from outside the environment",
    what: "The bucket policy contains an Allow statement for writes. Its effective reach depends on how the policy applies to the grantee, the resource and the request.",
    why: "A writer can change files served by the distribution.",
    fix: "Confirm who the write statement admits, every caller or a named account, and that each should publish to this bucket.",
    agent:
      "Identify the write statement in the cited policy and ask the owner to confirm who it admits, every caller or a named account, before proposing a change. Do not change the policy before the owner confirms.",
  },
});
