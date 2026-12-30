# CloudFormation change-row captures

Who this is for: fixture provenance for maintainers changing the setup change-row captures. It is not needed to
install or operate Warden; see [operations](operations.md) and [development](development.md) instead.

These pages were captured from CloudFormation `DescribeChangeSet`. The request used the change-set ARN as `ChangeSetName`. It omitted `StackName` and `IncludePropertyValues`. The checksums below identify the original response bytes.

Only the following values are substituted in the product fixtures.

- The AWS account ID wherever it appears.
- The names and UUIDs carried by `ChangeSetName`, `ChangeSetId`, `StackId` and `StackName`.
- The SNS topic names in the three update pages' `PhysicalResourceId` values.

Every other key and value, every array length and the order of the 49 rows match the raw pages. Each approved comparison tuple matches the capture.

| Product fixture | Raw capture | SHA-256 of the raw page |
| --- | --- | --- |
| `a05e-create.live-captured.json.txt` | `create-page-01.json` | `2cf07b878bd29cc815c5973a2d8a8188683c30917394d8d0f0f03945af6ea315` |
| `modify-in-place.live-captured.json.txt` | `modify-in-place-page-01.json` | `8f816cd4021283b7cd8ac4724d6554976bc822a72eb8d809757afd690bb993a2` |
| `modify-replacement.live-captured.json.txt` | `modify-replacement-page-01.json` | `c3d1f2a6597ea7ef8fc0507416ea2ab5288717d7cd33582f9e43724e3ee87680` |
| `remove.live-captured.json.txt` | `remove-page-01.json` | `dc7f8c5223c7f8274afec91f939b93ebab23860f07db3033bfed713949f92db0` |

## Executed change rows and installation-service updates

The executed corpus preserves the original `Changes` arrays across 12 pages.
The two installation-service update previews preserve their seven-row and
40-row results. The larger response shows what happened when stack tags were
changed. The smaller response shows the update that kept the stack tags.

These fixtures contain the change rows, and each test supplies its own response
envelope, parameter values and pagination cursor. The account substitution
also applies to the account component of a captured physical resource ID.
The EKS inventories are assembled separately against the released templates.
