#!/bin/sh
# Some packages omit the licence file shared by the other packages in their project.
set -eu
cd node_modules
for package in @aws-sdk/credential-provider-http @aws-sdk/credential-provider-login @aws-sdk/nested-clients; do
  if [ ! -f "$package/LICENSE" ]; then cp @aws-sdk/client-s3/LICENSE "$package/LICENSE"; fi
done
if [ ! -f proxy-agent-negotiate/LICENSE ]; then cp agent-base/LICENSE proxy-agent-negotiate/LICENSE; fi
