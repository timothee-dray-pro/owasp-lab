import mongoose from "mongoose";
import { loadConfig } from "./config.js";
import { ensureDashboardUser } from "./models/user.js";
import { buildCollector } from "./server.js";

async function main(): Promise<void> {
  const config = loadConfig();
  await mongoose.connect(config.mongoUrl);
  await mongoose.syncIndexes();
  await ensureDashboardUser(config.dashboardUser, config.dashboardPassword);
  const { httpServer } = buildCollector(config);
  httpServer.listen(config.port, config.host, () => {
    console.info(`Collecteur à l'écoute sur http://${config.host}:${config.port}`);
  });
  const stop = (): void => {
    httpServer.close();
    void mongoose.disconnect().then(() => process.exit(0));
  };
  process.on("SIGTERM", stop);
  process.on("SIGINT", stop);
}

main().catch((err: unknown) => {
  console.error(err);
  process.exit(1);
});
