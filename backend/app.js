import Fastify from "fastify";
import { config } from "dotenv";
import cookie from "@fastify/cookie";
import cors from "@fastify/cors";
import helmet from "@fastify/helmet";
import rateLimit from "@fastify/rate-limit";
import formbody from "@fastify/formbody";
import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { connectDB } from "./database/dbconnection.js";
import { errorHandler } from "./middlewares/error.js";
import userRouter from "./routes/userRouter.js";
import { removeUnverifiedAccounts } from "./automation/removeUnverifiedAccounts.js";

config({ path: resolve(dirname(fileURLToPath(import.meta.url)), "config.env") });

export const app = Fastify({
  logger: {
    redact: [
      "req.headers.authorization",
      "req.headers.cookie",
      "body.password",
      "body.confirmPassword",
      "body.otp",
    ],
  },
  bodyLimit: 1024 * 1024, // 1MB payload limit
  trustProxy: 1, // Sirf 1 reverse proxy hop par trust karein (rate-limit bypass se bachne ke liye)
});

// 1. Security Headers
await app.register(helmet, {
  contentSecurityPolicy: process.env.NODE_ENV === "production",
});

// 2. Global Rate Limiting
await app.register(rateLimit, {
  max: 100,
  timeWindow: "1 minute",
});

// 3. Strict CORS
const allowedOrigins = process.env.FRONTEND_URL
  ? [process.env.FRONTEND_URL]
  : [];

await app.register(cors, {
  origin: (origin, cb) => {
    if (!origin || allowedOrigins.includes(origin)) {
      cb(null, true);
      return;
    }
    cb(new Error("Not allowed by CORS"), false);
  },
  methods: ["GET", "POST", "PUT", "DELETE"],
  credentials: true,
});

await app.register(cookie);
await app.register(formbody);

await app.register(userRouter, { prefix: "/api/v1/user" });

app.setErrorHandler(errorHandler);

removeUnverifiedAccounts();
connectDB();