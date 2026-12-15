import bcrypt from "bcryptjs";
import { Schema, model } from "mongoose";

const userSchema = new Schema(
  {
    username: { type: String, required: true, unique: true },
    passwordHash: { type: String, required: true },
    role: { type: String, enum: ["analyst"], default: "analyst" },
  },
  { versionKey: false, timestamps: true },
);

export const UserModel = model("User", userSchema);

export const BCRYPT_COST = 12;

/** Create the dashboard account from the environment if it does not exist yet. */
export async function ensureDashboardUser(username: string, password: string, cost = BCRYPT_COST): Promise<void> {
  const existing = await UserModel.findOne({ username }).lean();
  if (existing) return;
  await UserModel.create({ username, passwordHash: await bcrypt.hash(password, cost) });
}
