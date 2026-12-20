import { pool } from "../database/dbconnection.js";
import bcrypt from "bcrypt";
import jwt from "jsonwebtoken";
import crypto from "crypto";

// 1. Create User
export const createUser = async ({ name, email, password, phone }) => {
  const hashedPassword = await bcrypt.hash(password, 12);

  const query = `
    INSERT INTO users (name, email, password, phone)
    VALUES ($1, $2, $3, $4)
    RETURNING id, name, email, phone, account_verified, token_version, created_at
  `;

  const result = await pool.query(query, [name, email, hashedPassword, phone]);
  return result.rows[0];
};

// 2. Find User By Email
export const findUserByEmail = async (email, includePassword = false) => {
  const query = includePassword
    ? `SELECT * FROM users WHERE email = $1`
    : `SELECT id, name, email, phone, account_verified, token_version, created_at
       FROM users WHERE email = $1`;

  const result = await pool.query(query, [email]);
  return result.rows[0] || null;
};

// 3. Find User By Phone
export const findUserByPhone = async (phone, includePassword = false) => {
  const query = includePassword
    ? `SELECT * FROM users WHERE phone = $1`
    : `SELECT id, name, email, phone, account_verified, token_version, created_at
       FROM users WHERE phone = $1`;

  const result = await pool.query(query, [phone]);
  return result.rows[0] || null;
};

// 4. Find User By ID
export const findUserById = async (id) => {
  const result = await pool.query(
    `SELECT id, name, email, phone, account_verified, token_version, created_at
     FROM users WHERE id = $1`,
    [id]
  );

  return result.rows[0] || null;
};

// 5. Compare Password
export const comparePassword = async (enteredPassword, hashedPassword) => {
  return bcrypt.compare(enteredPassword, hashedPassword);
};

// 6. Generate Verification Code
export const generateVerificationCode = () => {
  return crypto.randomInt(10000, 100000);
};

// 7. Save Verification Code (resets otp_attempts)
export const saveVerificationCode = async (userId, code) => {
  const result = await pool.query(
    `UPDATE users
     SET verification_code = $1,
         verification_code_expire = NOW() + INTERVAL '10 minutes',
         otp_attempts = 0
     WHERE id = $2
     RETURNING id`,
    [code, userId]
  );

  return result.rows[0];
};

// 8. Increment OTP Attempts (for brute-force protection)
export const incrementOtpAttempts = async (userId) => {
  const result = await pool.query(
    `UPDATE users
     SET otp_attempts = otp_attempts + 1
     WHERE id = $1
     RETURNING otp_attempts`,
    [userId]
  );

  return result.rows[0]?.otp_attempts ?? 0;
};

// 9. Find Unverified Users
export const findUnverifiedUsers = async (email, phone) => {
  const result = await pool.query(
    `SELECT *
     FROM users
     WHERE account_verified = FALSE
       AND (email = $1 OR phone = $2)
     ORDER BY created_at DESC`,
    [email, phone]
  );

  return result.rows;
};

// 10. Delete Other Unverified Users
export const deleteOtherUnverifiedUsers = async (userId, email, phone) => {
  await pool.query(
    `DELETE FROM users
     WHERE id != $1
       AND account_verified = FALSE
       AND (email = $2 OR phone = $3)`,
    [userId, email, phone]
  );
};

// 11. Verify User
export const verifyUser = async (userId) => {
  const result = await pool.query(
    `UPDATE users
     SET account_verified = TRUE,
         verification_code = NULL,
         verification_code_expire = NULL,
         otp_attempts = 0
     WHERE id = $1
     RETURNING id, name, email, phone, account_verified, token_version`,
    [userId]
  );

  return result.rows[0] || null;
};

// 12. Generate JWT (includes tokenVersion & explicit HS256)
export const generateToken = (userId, tokenVersion = 0) => {
  return jwt.sign(
    { id: userId, tokenVersion },
    process.env.JWT_SECRET_KEY,
    {
      algorithm: "HS256",
      expiresIn: process.env.JWT_EXPIRE,
    }
  );
};

// 13. Generate Reset Password Token
export const generateResetPasswordToken = () => {
  const resetToken = crypto.randomBytes(32).toString("hex");

  const hashedToken = crypto
    .createHash("sha256")
    .update(resetToken)
    .digest("hex");

  return { resetToken, hashedToken };
};

// 14. Save Reset Password Token
export const saveResetPasswordToken = async (userId, hashedToken) => {
  await pool.query(
    `UPDATE users
     SET reset_password_token = $1,
         reset_password_expire = NOW() + INTERVAL '15 minutes'
     WHERE id = $2`,
    [hashedToken, userId]
  );
};

// 15. Find User By Reset Token
export const findUserByResetToken = async (hashedToken) => {
  const result = await pool.query(
    `SELECT * FROM users
     WHERE reset_password_token = $1
       AND reset_password_expire > NOW()`,
    [hashedToken]
  );

  return result.rows[0] || null;
};

// 16. Update Password (increments token_version to invalidate old JWTs)
export const updatePassword = async (userId, password) => {
  const hashedPassword = await bcrypt.hash(password, 12);

  const result = await pool.query(
    `UPDATE users
     SET password = $1,
         reset_password_token = NULL,
         reset_password_expire = NULL,
         token_version = token_version + 1
     WHERE id = $2
     RETURNING id, name, email, phone, account_verified, token_version`,
    [hashedPassword, userId]
  );

  return result.rows[0] || null;
};