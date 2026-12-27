// Example worker: Database Query
// Query database and return results
export default async function handler({ db, cache, s3 }, params) {
    try {
        const { query, limit = 10 } = params;

        // If no query provided, return stats
        if (!query) {
            // Get user table list (exclude internal LibSQL & V8Box metadata tables)
            const tables = await db.execute(
                "SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%' AND name NOT LIKE 'libsql_%' AND name NOT LIKE '__v8box_%' AND name NOT LIKE 'v8db_%' ORDER BY name"
            );
            const availableTables = tables.rows.map((r: Record<string, unknown>) => String(r.name));

            return {
                success: true,
                message: "Provide 'query' parameter to execute SQL",
                availableTables,
                example: availableTables.length > 0
                    ? `/run/query?query=SELECT * FROM ${availableTables[0]} LIMIT 10`
                    : "/run/query?query=SELECT 1 AS ok"
            };
        }

        // Check cache first
        const cacheKey = `query:${query}`;
        const cachedRaw = await cache.get(cacheKey);
        if (cachedRaw) {
            const rows = JSON.parse(cachedRaw);
            return {
                success: true,
                rows,
                rowCount: rows.length,
                cached: true,
                timestamp: new Date().toISOString()
            };
        }

        // Execute query
        const result = await db.execute(query);

        // Cache result for 60 seconds (BigInt-safe)
        const safeJson = JSON.stringify(result.rows, (_, v) => typeof v === "bigint" ? v.toString() : v);
        await cache.setex(cacheKey, 60, safeJson);

        return {
            success: true,
            rows: result.rows,
            columns: result.columns,
            rowCount: result.rows.length,
            cached: false,
            timestamp: new Date().toISOString()
        };
    } catch (error) {
        return {
            success: false,
            error: error.message
        };
    }
}
