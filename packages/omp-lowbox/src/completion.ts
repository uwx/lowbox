/** `completion()` for sandboxed cells: the model is called by omp, which keeps the credentials. */
import { completeSimple } from "@oh-my-pi/pi-ai";
import type { ExtensionContext } from "@oh-my-pi/pi-coding-agent";
import { LowboxError } from "@lowbox/client";

export interface CompletionRequest {
  prompt: string;
  model: "smol" | "default" | "slow";
  system?: string;
  schema?: Record<string, unknown>;
}

/** Arguments come from sandboxed code, so nothing about them is assumed. */
export function parseCompletionRequest(args: unknown): CompletionRequest {
  const { prompt, model, system, schema } = (args ?? {}) as Record<string, unknown>;
  if (typeof prompt !== "string" || !prompt) throw new LowboxError("completion needs a non-empty prompt");
  if (model !== "smol" && model !== "default" && model !== "slow") {
    throw new LowboxError('completion model must be "smol", "default" or "slow"');
  }
  if (schema != null && (typeof schema !== "object" || Array.isArray(schema))) {
    throw new LowboxError("completion schema must be an object");
  }
  return {
    prompt,
    model,
    ...(typeof system === "string" && system ? { system } : {}),
    ...(schema ? { schema: schema as Record<string, unknown> } : {}),
  };
}

const RESPOND = "respond";

export async function complete(
  request: CompletionRequest,
  ctx: ExtensionContext,
  signal: AbortSignal,
): Promise<unknown> {
  const model = request.model === "default" ? ctx.model : ctx.models.resolve(`@${request.model}`);
  if (!model) throw new LowboxError(`no model is available for "${request.model}"`);
  const apiKey = await ctx.modelRegistry.getApiKey(model);
  if (apiKey === undefined) throw new LowboxError(`no API key for ${model.provider}`);
  const { schema, system, prompt } = request;
  const message = await completeSimple(
    model,
    {
      ...(system ? { systemPrompt: [system] } : {}),
      messages: [{ role: "user", content: prompt, timestamp: Date.now() }],
      ...(schema
        ? { tools: [{ name: RESPOND, description: "Return the answer.", parameters: schema }] }
        : {}),
    },
    { apiKey, signal, ...(schema ? { toolChoice: { type: "tool" as const, name: RESPOND } } : {}) },
  );
  if (message.stopReason === "error" || message.stopReason === "aborted") {
    throw new LowboxError(message.errorMessage ?? "the model request failed");
  }
  if (schema) {
    const call = message.content.find((part) => part.type === "toolCall");
    if (!call) throw new LowboxError("the model did not return structured data");
    return call.arguments;
  }
  return message.content.flatMap((part) => (part.type === "text" ? [part.text] : [])).join("");
}
