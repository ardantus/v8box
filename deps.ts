export { Hono } from "hono";
export { getCookie, setCookie, deleteCookie } from "hono/cookie";
export type { Context, Next } from "hono";
export { createClient } from "@libsql/client";
export type { Client as LibSQLClient } from "@libsql/client";

import RedisClient from "ioredis";
export type Redis = RedisClient;
export async function connect(url: string): Promise<RedisClient> {
  const redis = new RedisClient(url, {
    lazyConnect: true,
    connectTimeout: 5000,
    maxRetriesPerRequest: 1,
    retryStrategy: null,
  });
  redis.on("error", (err) => console.error("Valkey connection error:", err.message));
  await redis.connect();
  return redis;
}

export {
  S3Client, ListObjectsV2Command, ListBucketsCommand, DeleteObjectCommand,
  DeleteBucketCommand, CopyObjectCommand, PutObjectCommand, GetObjectCommand,
  CreateBucketCommand,
} from "@aws-sdk/client-s3";
export type { S3Client as S3ClientType } from "@aws-sdk/client-s3";
export { default as JSZip } from "jszip";
export { join, extname, basename } from "node:path";
import { access, mkdir } from "node:fs/promises";
export async function exists(filePath: string): Promise<boolean> {
  try { await access(filePath); return true; }
  catch (error) {
    if ((error as NodeJS.ErrnoException).code === "ENOENT") return false;
    throw error;
  }
}
export async function ensureDir(dir: string): Promise<void> { await mkdir(dir, { recursive: true }); }
