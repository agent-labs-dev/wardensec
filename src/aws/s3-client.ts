import { S3Client, type S3ClientConfig } from "@aws-sdk/client-s3";

// Every S3 client the product makes: by path, so no host carries a bucket's long name; a wrong region fails there.
export function s3ClientOf(config: S3ClientConfig): S3Client {
  return new S3Client({ ...config, forcePathStyle: true, followRegionRedirects: false });
}
