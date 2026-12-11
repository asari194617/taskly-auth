import { readFile } from "node:fs/promises";
import { resolve } from "node:path";
import { DeleteObjectsCommand, ListObjectsV2Command, PutObjectCommand } from "@aws-sdk/client-s3";
import { listFiles, objectMetadata, uploadOrder } from "./deploy-plan.mjs";

export async function listObjectKeys(client, bucket) {
  const keys = [];
  let continuationToken;
  do {
    const result = await client.send(new ListObjectsV2Command({
      Bucket: bucket,
      ContinuationToken: continuationToken,
    }));
    keys.push(...(result.Contents ?? []).flatMap((object) => object.Key ? [object.Key] : []));
    continuationToken = result.IsTruncated ? result.NextContinuationToken : undefined;
  } while (continuationToken);
  return keys;
}

export async function deployS3(client, bucket, dist) {
  const files = await listFiles(dist);
  for (const key of uploadOrder(files)) {
    const metadata = objectMetadata(key);
    await client.send(new PutObjectCommand({
      Bucket: bucket,
      Key: key,
      Body: await readFile(resolve(dist, key)),
      ContentType: metadata.contentType,
      CacheControl: metadata.cacheControl,
    }));
    console.log(`uploaded ${key}`);
  }

  const expected = new Set(files);
  const stale = (await listObjectKeys(client, bucket)).filter((key) => !expected.has(key));
  for (let index = 0; index < stale.length; index += 1000) {
    const batch = stale.slice(index, index + 1000);
    const result = await client.send(new DeleteObjectsCommand({
      Bucket: bucket,
      Delete: { Objects: batch.map((Key) => ({ Key })), Quiet: true },
    }));
    if (result.Errors?.length) throw new Error(`Failed to delete ${result.Errors.length} stale object(s)`);
    console.log(`deleted ${batch.length} stale object(s)`);
  }
}
