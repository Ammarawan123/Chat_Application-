import ErrorHandler from "../middlewares/error.js";
import {
  createUser,
  findUserByEmail,
  findUserByPhone,
  findUserById,
  comparePassword,
  generateVerificationCode,
  saveVerificationCode,
  incrementOtpAttempts,
  findUnverifiedUsers,
  deleteOtherUnverifiedUsers,
  verifyUser,
  generateToken,
  generateResetPasswordToken,
  saveResetPasswordToken,
  findUserByResetToken,
  updatePassword,
} from "../models/useModel.js";

import { sendEmail } from "../utils/sendEmail.js";
import twilio from "twilio";
import crypto from "crypto";

// Twilio client
const client = twilio(
  process.env.TWILIO_SID,
  process.env.TWILIO_AUTH_TOKEN
);

// ============================================
// HELPER FUNCTIONS
// ============================================

const isNonEmptyString = (val) =>
  typeof val === "string" && val.trim().length > 0;

const validatePhoneNumber = (phone) => {
  return typeof phone === "string" && /^\+923\d{9}$/.test(phone);
};

const validatePassword = (password) => {
  return (
    typeof password === "string" &&
    password.length >= 8 &&
    password.length <= 32
  );
};

const timingSafeEqualString = (a, b) => {
  const bufA = Buffer.from(String(a), "utf8");
  const bufB = Buffer.from(String(b), "utf8");
  if (bufA.length !== bufB.length) return false;
  return crypto.timingSafeEqual(bufA, bufB);
};

const sendAuthToken = (user, statusCode, message, reply) => {
  const token = generateToken(user.id, user.token_version ?? 0);

  const cookieOptions = {
    path: "/",
    httpOnly: true,
    secure: process.env.NODE_ENV === "production",
    sameSite: "lax", // Same-site ho to "strict" kar dein
    maxAge: 7 * 24 * 60 * 60, // 7 days (seconds)
  };

  return reply
    .setCookie("token", token, cookieOptions)
    .code(statusCode)
    .send({
      success: true,
      message,
      user: {
        id: user.id,
        name: user.name,
        email: user.email,
        phone: user.phone,
        account_verified: user.account_verified,
      },
    });
};

// ============================================
// EMAIL TEMPLATE
// ============================================

function generateEmailTemplate(verificationCode) {
  return `
    <div style="font-family: Arial, sans-serif; max-width: 600px; margin: 0 auto; padding: 20px; border: 1px solid #ddd; border-radius: 8px; background-color: #f9f9f9;">
      <h2 style="color: #4CAF50; text-align: center;">Verification Code</h2>
      <p>Dear User,</p>
      <p>Your verification code is:</p>
      <div style="text-align: center; margin: 20px 0;">
        <span style="font-size: 24px; font-weight: bold; color: #4CAF50;">
          ${verificationCode}
        </span>
      </div>
      <p>Please use this code to verify your account. The code will expire in 10 minutes.</p>
      <p>If you did not request this, please ignore this email.</p>
      <footer style="margin-top: 20px; text-align: center;">
        Thank you,<br />Your Company Team
      </footer>
    </div>
  `;
}

// ============================================
// SEND VERIFICATION CODE
// ============================================

async function sendVerificationCode(
  verificationMethod,
  verificationCode,
  name,
  email,
  phone,
  reply
) {
  if (verificationMethod === "email") {
    await sendEmail({
      email,
      subject: "Your Verification Code",
      message: generateEmailTemplate(verificationCode),
    });

    return reply.code(200).send({
      success: true,
      message: `Verification email successfully sent to ${name}`,
    });
  }

  if (verificationMethod === "phone") {
    const codeWithSpaces = verificationCode.toString().split("").join(" ");

    await client.calls.create({
      twiml: `
        <Response>
          <Say>
            Your verification code is ${codeWithSpaces}.
            Your verification code is ${codeWithSpaces}.
          </Say>
        </Response>
      `,
      from: process.env.TWILIO_PHONE_NUMBER,
      to: phone,
    });

    return reply.code(200).send({
      success: true,
      message: "OTP sent successfully.",
    });
  }

  throw new ErrorHandler("Invalid verification method.", 400);
}

// ============================================
// REGISTER
// ============================================

export const register = async (request, reply) => {
  const { name, email, phone, password, verificationMethod } =
    request.body || {};

  if (
    !isNonEmptyString(name) ||
    !isNonEmptyString(email) ||
    !isNonEmptyString(phone) ||
    !isNonEmptyString(password) ||
    !isNonEmptyString(verificationMethod)
  ) {
    throw new ErrorHandler("All fields are required.", 400);
  }

  const normalizedEmail = email.trim().toLowerCase();

  if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(normalizedEmail)) {
    throw new ErrorHandler("Invalid email address.", 400);
  }

  if (!validatePhoneNumber(phone)) {
    throw new ErrorHandler("Invalid phone number.", 400);
  }

  if (!validatePassword(password)) {
    throw new ErrorHandler(
      "Password must contain between 8 and 32 characters.",
      400
    );
  }

  if (!["email", "phone"].includes(verificationMethod)) {
    throw new ErrorHandler("Invalid verification method.", 400);
  }

  const existingEmailUser = await findUserByEmail(normalizedEmail, true);

  if (existingEmailUser?.account_verified) {
    throw new ErrorHandler("Email is already registered.", 400);
  }

  const existingPhoneUser = await findUserByPhone(phone);

  if (existingPhoneUser && existingPhoneUser.id !== existingEmailUser?.id) {
    throw new ErrorHandler("Phone number is already registered.", 400);
  }

  const pendingUsers = await findUnverifiedUsers(normalizedEmail, phone);

  if (pendingUsers.length > 3) {
    throw new ErrorHandler(
      "Maximum registration attempts exceeded. Please try again later.",
      429
    );
  }

  const user =
    existingEmailUser ||
    (await createUser({
      name: name.trim(),
      email: normalizedEmail,
      phone,
      password,
    }));

  const verificationCode = generateVerificationCode();

  await saveVerificationCode(user.id, verificationCode);

  return await sendVerificationCode(
    verificationMethod,
    verificationCode,
    name.trim(),
    normalizedEmail,
    phone,
    reply
  );
};

// ============================================
// VERIFY OTP
// ============================================

export const verifyOTP = async (request, reply) => {
  const { email, otp, phone } = request.body || {};

  if (!otp || (!email && !phone)) {
    throw new ErrorHandler("Email or phone and OTP are required.", 400);
  }

  if (email && typeof email !== "string") {
    throw new ErrorHandler("Invalid email format.", 400);
  }

  if (phone && !validatePhoneNumber(phone)) {
    throw new ErrorHandler("Invalid phone number.", 400);
  }

  if (!/^\d{5}$/.test(String(otp))) {
    throw new ErrorHandler("Invalid OTP format.", 400);
  }

  const normalizedEmail = email ? email.trim().toLowerCase() : null;

  const userEntries = await findUnverifiedUsers(
    normalizedEmail,
    phone || null
  );

  const user = userEntries.find((entry) => {
    const emailMatches = !normalizedEmail || entry.email === normalizedEmail;
    const phoneMatches = !phone || entry.phone === phone;
    return emailMatches && phoneMatches;
  });

  if (!user) {
    throw new ErrorHandler("Invalid OTP or verification details.", 400);
  }

  if (user.otp_attempts >= 5) {
    throw new ErrorHandler(
      "Too many failed attempts. Please request a new OTP.",
      429
    );
  }

  // Timing-safe comparison + failed attempt tracking
  if (!timingSafeEqualString(user.verification_code, otp)) {
    await incrementOtpAttempts(user.id);
    throw new ErrorHandler("Invalid OTP or verification details.", 400);
  }

  const currentTime = Date.now();
  const expiryTime = new Date(user.verification_code_expire).getTime();

  if (!expiryTime || currentTime > expiryTime) {
    throw new ErrorHandler("OTP has expired.", 400);
  }

  await deleteOtherUnverifiedUsers(user.id, user.email, user.phone);

  const verifiedUser = await verifyUser(user.id);

  if (!verifiedUser) {
    throw new ErrorHandler("Account verification failed.", 500);
  }

  return sendAuthToken(
    verifiedUser,
    200,
    "Account verified successfully.",
    reply
  );
};

// ============================================
// LOGIN
// ============================================

export const login = async (request, reply) => {
  const { email, password } = request.body || {};

  if (!isNonEmptyString(email) || !isNonEmptyString(password)) {
    throw new ErrorHandler("Email and password are required.", 400);
  }

  const normalizedEmail = email.trim().toLowerCase();

  const user = await findUserByEmail(normalizedEmail, true);

  if (!user || !user.account_verified) {
    throw new ErrorHandler("Invalid email or password.", 401);
  }

  const isPasswordMatched = await comparePassword(password, user.password);

  if (!isPasswordMatched) {
    throw new ErrorHandler("Invalid email or password.", 401);
  }

  return sendAuthToken(user, 200, "User logged in successfully.", reply);
};

// ============================================
// LOGOUT
// ============================================

export const logout = async (request, reply) => {
  return reply
    .clearCookie("token", {
      path: "/",
      httpOnly: true,
      secure: process.env.NODE_ENV === "production",
      sameSite: "lax",
    })
    .code(200)
    .send({
      success: true,
      message: "Logged out successfully.",
    });
};

// ============================================
// GET CURRENT USER
// ============================================

export const getUser = async (request, reply) => {
  const userId = request.user?.id;

  if (!userId) {
    throw new ErrorHandler("Unauthorized.", 401);
  }

  const user = await findUserById(userId);

  if (!user) {
    throw new ErrorHandler("User not found.", 404);
  }

  return reply.code(200).send({
    success: true,
    user,
  });
};

// ============================================
// FORGOT PASSWORD
// ============================================

export const forgotPassword = async (request, reply) => {
  const { email } = request.body || {};

  if (!isNonEmptyString(email)) {
    throw new ErrorHandler("Email is required.", 400);
  }

  const normalizedEmail = email.trim().toLowerCase();

  const user = await findUserByEmail(normalizedEmail);

  // User enumeration se bachne ke liye hamesha generic 200 response
  if (!user || !user.account_verified) {
    return reply.code(200).send({
      success: true,
      message: "If an account with that email exists, a reset link has been sent.",
    });
  }

  const { resetToken, hashedToken } = generateResetPasswordToken();

  await saveResetPasswordToken(user.id, hashedToken);

  const resetPasswordUrl = `${process.env.FRONTEND_URL}/password/reset/${resetToken}`;

  const message = `
    Your password reset link is:

    ${resetPasswordUrl}

    This link will expire in 15 minutes.

    If you did not request this email, please ignore it.
  `;

  try {
    await sendEmail({
      email: user.email,
      subject: "Password Reset Request",
      message,
    });

    return reply.code(200).send({
      success: true,
      message: "If an account with that email exists, a reset link has been sent.",
    });
  } catch (error) {
    await poolCleanupResetToken(user.id);
    throw error;
  }
};

// ============================================
// RESET PASSWORD
// ============================================

export const resetPassword = async (request, reply) => {
  const { token } = request.params;
  const { password, confirmPassword } = request.body || {};

  if (!isNonEmptyString(password) || !isNonEmptyString(confirmPassword)) {
    throw new ErrorHandler("Password and confirm password are required.", 400);
  }

  if (!validatePassword(password)) {
    throw new ErrorHandler(
      "Password must contain between 8 and 32 characters.",
      400
    );
  }

  if (password !== confirmPassword) {
    throw new ErrorHandler(
      "Password and confirm password do not match.",
      400
    );
  }

  if (!isNonEmptyString(token)) {
    throw new ErrorHandler("Reset token is required.", 400);
  }

  const hashedToken = crypto.createHash("sha256").update(token).digest("hex");

  const user = await findUserByResetToken(hashedToken);

  if (!user) {
    throw new ErrorHandler(
      "Reset password token is invalid or expired.",
      400
    );
  }

  const updatedUser = await updatePassword(user.id, password);

  if (!updatedUser) {
    throw new ErrorHandler("Password update failed.", 500);
  }

  return sendAuthToken(
    updatedUser,
    200,
    "Password reset successfully.",
    reply
  );
};

// ============================================
// CLEANUP HELPER
// ============================================

async function poolCleanupResetToken(userId) {
  const { pool } = await import("../database/dbconnection.js");

  await pool.query(
    `UPDATE users
     SET reset_password_token = NULL,
         reset_password_expire = NULL
     WHERE id = $1`,
    [userId]
  );
}