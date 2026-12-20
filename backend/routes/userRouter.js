import {
  register,
  verifyOTP,
  login,
  logout,
  getUser,
  forgotPassword,
  resetPassword,
} from "../controllers/userController.js";
import { isAuthenticated } from "../middlewares/auth.js";

const authRateLimit = {
  config: { rateLimit: { max: 5, timeWindow: "1 minute" } },
};

const registerSchema = {
  body: {
    type: "object",
    required: ["name", "email", "phone", "password", "verificationMethod"],
    additionalProperties: false,
    properties: {
      name: { type: "string", minLength: 1, maxLength: 255 },
      email: { type: "string", format: "email", maxLength: 255 },
      phone: { type: "string", pattern: "^\\+923\\d{9}$" },
      password: { type: "string", minLength: 8, maxLength: 32 },
      verificationMethod: { type: "string", enum: ["email", "phone"] },
    },
  },
};

const loginSchema = {
  body: {
    type: "object",
    required: ["email", "password"],
    additionalProperties: false,
    properties: {
      email: { type: "string", format: "email", maxLength: 255 },
      password: { type: "string", minLength: 1, maxLength: 128 },
    },
  },
};

const otpSchema = {
  body: {
    type: "object",
    required: ["otp"],
    additionalProperties: false,
    properties: {
      email: { type: "string", format: "email", maxLength: 255 },
      phone: { type: "string", pattern: "^\\+923\\d{9}$" },
      otp: { type: ["string", "number"] },
    },
  },
};

const forgotPasswordSchema = {
  body: {
    type: "object",
    required: ["email"],
    additionalProperties: false,
    properties: {
      email: { type: "string", format: "email", maxLength: 255 },
    },
  },
};

const resetPasswordSchema = {
  body: {
    type: "object",
    required: ["password", "confirmPassword"],
    additionalProperties: false,
    properties: {
      password: { type: "string", minLength: 8, maxLength: 32 },
      confirmPassword: { type: "string", minLength: 8, maxLength: 32 },
    },
  },
};

export default async function userRouter(fastify, options) {
  fastify.post("/register", { ...authRateLimit, schema: registerSchema }, register);
  fastify.post("/otp-verification", { ...authRateLimit, schema: otpSchema }, verifyOTP);
  fastify.post("/login", { ...authRateLimit, schema: loginSchema }, login);
  fastify.post("/logout", { preHandler: [isAuthenticated] }, logout);
  fastify.get("/me", { preHandler: [isAuthenticated] }, getUser);
  fastify.post("/password/forgot", { ...authRateLimit, schema: forgotPasswordSchema }, forgotPassword);
  fastify.put("/password/reset/:token", { ...authRateLimit, schema: resetPasswordSchema }, resetPassword);
}