import ErrorHandler from "./error.js";
import jwt from "jsonwebtoken";
import { findUserById } from "../models/useModel.js";

export const isAuthenticated = async (request, reply) => {
  const token = request.cookies?.token;
  if (!token || typeof token !== "string") {
    throw new ErrorHandler("User is not authenticated.", 401);
  }

  if (!process.env.JWT_SECRET_KEY) {
    throw new ErrorHandler("Server configuration error.", 500);
  }

  // Algorithm pinning (HS256)
  const decoded = jwt.verify(token, process.env.JWT_SECRET_KEY, {
    algorithms: ["HS256"],
  });

  const user = await findUserById(decoded.id);
  if (!user) {
    throw new ErrorHandler("User not found.", 404);
  }

  // Password reset ke baad purane tokens reject karne ke liye
  if (
    decoded.tokenVersion !== undefined &&
    user.token_version !== undefined &&
    decoded.tokenVersion !== user.token_version
  ) {
    throw new ErrorHandler("Session expired. Please log in again.", 401);
  }

  request.user = user;
};