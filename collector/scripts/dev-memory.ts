/**
 * Local development without Docker: start an in-memory MongoDB and the collector.
 *   npm run dev:memory        (honours the same environment variables as src/index.ts)
 */
import { MongoMemoryServer } from "mongodb-memory-server";
import mongoose from "mongoose";
import { loadConfig } from "../src/config.js";
import { ensureDashboardUser } from "../src/models/user.js";
import { buildCollector } from "../src/server.js";

const mongo = await MongoMemoryServer.create();
const config = { ...loadConfig(), mongoUrl: mongo.getUri("owasp_lab_events") };
await mongoose.connect(config.mongoUrl);
await mongoose.syncIndexes();
await ensureDashboardUser(config.dashboardUser, config.dashboardPassword);
const { httpServer } = buildCollector(config);
httpServer.listen(config.port, config.host, () => {
  console.info(`Collecteur (MongoDB en mémoire) sur http://${config.host}:${config.port}`);
});
