class ErrorHandler extends Error {
  constructor(message, statusCode) {
    super(message);
    this.statusCode = statusCode;
  }
}

export const errorHandler = (err, request, reply) => {
  request.log.error(err);

  let error = err;
  error.statusCode = error.statusCode || 500;
  error.message = error.message || "Internal server error.";

  // Fastify schema validation errors
  if (error.validation) {
    error = new ErrorHandler("Invalid request data.", 400);
  }

  // Invalid PostgreSQL syntax (e.g. wrong ID type)
  if (error.code === "22P02") {
    error = new ErrorHandler("Invalid input format.", 400);
  }

  // PostgreSQL unique constraint violation
  if (error.code === "23505") {
    const match = error.detail?.match(/\(([^)]+)\)=/);
    const field = match ? match[1] : "field";
    error = new ErrorHandler(`Duplicate ${field} entered.`, 400);
  }

  if (error.name === "JsonWebTokenError") {
    error = new ErrorHandler("Json Web Token is invalid, Try again.", 401);
  }

  if (error.name === "TokenExpiredError") {
    error = new ErrorHandler("Json Web Token is expired, Try again.", 401);
  }

  // Production mein internal 500 error details leak na hon
  const isProd = process.env.NODE_ENV === "production";
  const clientMessage =
    isProd && error.statusCode >= 500
      ? "Internal server error."
      : error.message;

  return reply.code(error.statusCode).send({
    success: false,
    message: clientMessage,
  });
};

export default ErrorHandler;