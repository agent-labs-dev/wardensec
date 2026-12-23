# Registry access and image provenance

Start with the resource and evidence in the finding. Check the change against the code and approvals that own the repository or workload.

| Finding | What to verify and fix |
|---|---|
| Repository permits public or external pulls | Compare the repository policy's principals and conditions to the approved consumers. Remove unintended grants in the code that manages the policy. Review available ECR and CloudTrail records for unexpected pulls. The policy alone shows permission to pull. |
| Repository allows tags to be overwritten | Check which deployments rely on tags before changing tag mutability. Update the repository and deployment definitions so releases use approved immutable images. |
| Workload uses an image from an unapproved registry | Compare the workload's resolved image to the approved registry and digest. If the source cannot be verified, escalate to the workload owner and replace it with an approved build. |
| Workload uses a tag without a digest | Resolve the intended release to a verified digest and pin that digest in the workload definition. Confirm the running image after rollout. |
