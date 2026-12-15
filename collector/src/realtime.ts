import type { Server as HttpServer, IncomingMessage } from "node:http";
import type { RequestHandler } from "express";
import { Server } from "socket.io";

export const SOCKET_EVENTS = { alert: "alert", event: "event" } as const;

/**
 * Socket.IO server sharing the Express session: only an authenticated analyst
 * can open a socket and receive alerts in real time.
 */
export function createRealtime(httpServer: HttpServer, sessionMiddleware: RequestHandler): Server {
  const io = new Server(httpServer, { serveClient: false, cors: undefined });
  io.engine.use(sessionMiddleware);
  io.use((socket, next) => {
    const request = socket.request as IncomingMessage & { session?: { userId?: string } };
    if (request.session?.userId) {
      next();
      return;
    }
    next(new Error("unauthorized"));
  });
  return io;
}
