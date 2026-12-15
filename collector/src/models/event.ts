import { Schema, model, type InferSchemaType } from "mongoose";
import { EVENT_TYPES } from "../types.js";

const eventSchema = new Schema(
  {
    type: { type: String, enum: EVENT_TYPES, required: true },
    ip: { type: String, required: true },
    module: { type: String, required: true },
    variant: { type: String, enum: ["vuln", "fixed", "lab"], required: true },
    path: { type: String, default: "" },
    method: { type: String, default: "GET" },
    status: { type: Number, default: null },
    details: { type: Schema.Types.Mixed, default: {} },
    timestamp: { type: Date, required: true },
    source: { type: String, default: "lab-flask" },
  },
  { versionKey: false, minimize: false },
);

// Queries: per-IP investigation, time-bucketed statistics, filtering by type.
eventSchema.index({ ip: 1, timestamp: -1 });
eventSchema.index({ timestamp: -1 });
eventSchema.index({ type: 1, timestamp: -1 });

export type EventDoc = InferSchemaType<typeof eventSchema>;
export const EventModel = model("Event", eventSchema);
