import { useEffect, useMemo, useState } from "react";
import { io } from "socket.io-client";
import type { Alert, LiveEvent } from "../types";

export interface LiveFeed {
  connected: boolean;
  alerts: Alert[];
  events: LiveEvent[];
}

const MAX_ITEMS = 200;

/** Subscribe to the collector's Socket.IO stream (session cookie sent automatically). */
export function useLiveFeed(initialAlerts: Alert[]): LiveFeed {
  const [connected, setConnected] = useState(false);
  const [pushed, setPushed] = useState<Alert[]>([]);
  const [events, setEvents] = useState<LiveEvent[]>([]);

  useEffect(() => {
    const socket = io({ path: "/socket.io", transports: ["websocket"], withCredentials: true });
    socket.on("connect", () => setConnected(true));
    socket.on("disconnect", () => setConnected(false));
    socket.on("alert", (alert: Alert) => setPushed((current) => [alert, ...current].slice(0, MAX_ITEMS)));
    socket.on("event", (event: LiveEvent) => setEvents((current) => [...current, event].slice(-2000)));
    return () => {
      socket.close();
    };
  }, []);

  const alerts = useMemo(() => {
    const ids = new Set(pushed.map((a) => a._id));
    return [...pushed, ...initialAlerts.filter((a) => !ids.has(a._id))].slice(0, MAX_ITEMS);
  }, [pushed, initialAlerts]);

  return { connected, alerts, events };
}
