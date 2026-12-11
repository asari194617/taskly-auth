import assert from "node:assert/strict";
import { mkdir, readFile, writeFile } from "node:fs/promises";
import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { CreateBucketCommand, GetObjectCommand, PutObjectCommand, S3Client } from "@aws-sdk/client-s3";
import { listFiles, objectMetadata } from "./deploy-plan.mjs";
import { deployS3, listObjectKeys } from "./deploy-s3.mjs";

const app = fileURLToPath(new URL("..", import.meta.url));
const dist = resolve(app, "dist");
const published = resolve(app, "published");
const bucket = "taskly-auth-qa-ui";
const client = new S3Client({ region: "us-east-1", endpoint: "https://127.0.0.1:9297", forcePathStyle: true });

try {
  await client.send(new CreateBucketCommand({ Bucket: bucket }));
  await client.send(new PutObjectCommand({ Bucket: bucket, Key: "assets/stale-qa-fixture.js", Body: "stale" }));
  await deployS3(client, bucket, dist);

  const keys = (await listObjectKeys(client, bucket)).sort();
  assert.deepEqual(keys, await listFiles(dist), "S3 contents differ from the prepared release");
  for (const key of keys) {
    const result = await client.send(new GetObjectCommand({ Bucket: bucket, Key: key }));
    const metadata = objectMetadata(key);
    assert.equal(result.ContentType, metadata.contentType, `Content-Type for ${key}`);
    assert.equal(result.CacheControl, metadata.cacheControl, `Cache-Control for ${key}`);
    const body = Buffer.from(await result.Body.transformToByteArray());
    if (!body.equals(await readFile(resolve(dist, key)))) throw new Error(`S3 body mismatch for ${key}`);
    const destination = resolve(published, key);
    await mkdir(dirname(destination), { recursive: true });
    await writeFile(destination, body);
  }
  console.log(`QA S3 round trip passed: ${keys.length} objects and one stale object removed`);
} finally {
  client.destroy();
}
