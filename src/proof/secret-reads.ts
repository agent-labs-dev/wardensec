// Reads that look like metadata but return configuration secrets, each with what it returns (the reason a pack step
// that needs one on a real resource is scored by analysis). The boundary's metadata reads never include one and the
// boundary denies each off flags. The list only grows; each addition changes the rendered boundary and its sha.

const ENV = "environment variables";
export const SECRET_BEARING_WHY: Readonly<Record<string, string>> = Object.freeze({
  "lambda:GetFunction": ENV,
  "lambda:GetFunctionConfiguration": ENV,
  "lambda:ListFunctions": ENV,
  "lambda:ListVersionsByFunction": ENV,
  "lambda:GetLayerVersion": "a link to the layer's code, which may embed literals",
  "ec2:DescribeInstanceAttribute": "userData",
  "ec2:DescribeLaunchTemplateVersions": "userData",
  "ec2:GetLaunchTemplateData": "userData",
  "ec2:GetConsoleOutput": "the boot console, where scripts print what they fetch",
  "ec2:GetPasswordData": "the Windows administrator password",
  "ecs:DescribeTaskDefinition": "container environment",
  "codebuild:BatchGetProjects": "plaintext build environment variables",
  "cloudformation:GetTemplate": "embedded parameters and literals",
  "glue:GetConnection": "connection passwords",
  "glue:GetConnections": "connection passwords",
  "elasticbeanstalk:DescribeConfigurationSettings": "environment properties",
  "ssm:GetDocument": "embedded literals",
});

export const SECRET_BEARING_READS: readonly string[] = Object.freeze(Object.keys(SECRET_BEARING_WHY));
