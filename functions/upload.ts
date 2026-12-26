// Example worker: S3 Upload
// Upload file to SeaweedFS S3 storage
export default async function handler({ db, cache, s3 }, params) {
    try {
        const { filename, content } = params;
        const getEnv = (k: string) => (typeof Deno !== "undefined" ? Deno.env.get(k) : process.env[k]);
        const bucket = params.bucket ||
            getEnv("S3_FUNCTIONS_BUCKET") ||
            getEnv("S3_DEFAULT_BUCKET") ||
            getEnv("S3_BUCKET") ||
            "v8box";

        if (!filename || !content) {
            return {
                success: false,
                error: "Missing filename or content parameter"
            };
        }

        // Upload to S3
        const { PutObjectCommand } = await import("@aws-sdk/client-s3");

        const command = new PutObjectCommand({
            Bucket: bucket,
            Key: filename,
            Body: new TextEncoder().encode(content),
            ContentType: "text/plain"
        });

        await s3.send(command);

        // Log to cache
        await cache.set(`upload:${filename}`, new Date().toISOString());

        return {
            success: true,
            message: "File uploaded successfully",
            bucket,
            filename: filename,
            size: content.length,
            timestamp: new Date().toISOString()
        };
    } catch (error) {
        return {
            success: false,
            error: error.message
        };
    }
}
