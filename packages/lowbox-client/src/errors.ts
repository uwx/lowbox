export class LowboxError extends Error {
  code?: number;
  data?: unknown;

  constructor(message: string, code?: number, data?: unknown) {
    super(message);
    this.name = "LowboxError";
    this.code = code;
    this.data = data;
  }
}
