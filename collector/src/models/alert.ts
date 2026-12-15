import { Schema, model, type InferSchemaType } from "mongoose";

const alertSchema = new Schema(
  {
    rule: { type: String, enum: ["bruteforce", "scan", "injection", "ssrf"], required: true },
    severity: { type: String, enum: ["low", "medium", "high", "critical"], required: true },
    ip: { type: String, required: true },
    title: { type: String, required: true },
    description: { type: String, required: true },
    module: { type: String, default: "" },
    evidence: { type: Schema.Types.Mixed, default: {} },
    eventCount: { type: Number, default: 1 },
    firstSeen: { type: Date, required: true },
    lastSeen: { type: Date, required: true },
  },
  { versionKey: false, timestamps: { createdAt: true, updatedAt: false }, minimize: false },
);

alertSchema.index({ createdAt: -1 });
alertSchema.index({ ip: 1, createdAt: -1 });
alertSchema.index({ rule: 1, severity: 1, createdAt: -1 });

export type AlertDoc = InferSchemaType<typeof alertSchema>;
export const AlertModel = model("Alert", alertSchema);
