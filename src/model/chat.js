// The chat agent and its subagents: a streaming tool loop over read-only tools.
import { repoTools, SYSTEM, createClient, fallbackParams } from './ai.js';

const MAX_SUBAGENTS = 8; // per reply, to bound cost

const SUBAGENT_TOOL = {
  name: 'run_subagent',
  description: 'Hand a self-contained investigation to a helper with its own fresh context and the same read-only tools. It sees only the task you write, so include everything it needs. Call it several times in one turn to run helpers side by side. Use it for separate, sizeable pieces of work, not for reading one file.',
  input_schema: { type: 'object', properties: { name: { type: 'string', description: 'Two or three words' }, task: { type: 'string' } }, required: ['name', 'task'], additionalProperties: false },
};

export function createChat({ repo, client: fixedClient }) {
  const tools = repoTools(repo, () => {});
  let history = [];

  // Runs one agent until it answers. `messages` is extended in place; the answer is returned.
  async function loop(run, messages, agent) {
    const { client, onEvent, signal, model, effort, steps, apiUrl, subagents } = run;
    const helpers = subagents && !agent;
    const role = agent
      ? 'You are a subagent. Do the task, then reply with a short factual report including file paths and line numbers.'
      : 'You are chatting with the developer in a terminal. Keep answers short and in plain text.';
    // A custom URL may reject options it does not know.
    const extra = apiUrl ? {} : { eager_input_streaming: true };
    const defs = [...tools.map((t) => ({ name: t.name, description: t.description, input_schema: t.input_schema, ...extra })), ...(helpers ? [{ ...SUBAGENT_TOOL, ...extra }] : [])];

    for (let step = 0; step < steps; step++) {
      const stream = client.beta.messages.stream({
        model,
        max_tokens: 64000,
        system: `${SYSTEM}\n${role} You cannot edit files or run commands.`,
        thinking: { type: 'adaptive' },
        output_config: { effort },
        cache_control: { type: 'ephemeral' },
        ...fallbackParams(model, apiUrl),
        tools: defs,
        messages,
      }, { signal });
      if (!agent) stream.on('text', (delta) => onEvent({ type: 'text', text: delta }));
      const message = await stream.finalMessage();
      const u = message.usage;
      onEvent({ type: 'usage', tokens: u.input_tokens + u.output_tokens + (u.cache_read_input_tokens ?? 0) + (u.cache_creation_input_tokens ?? 0) });
      messages.push({ role: 'assistant', content: message.content });
      if (message.stop_reason === 'end_turn') return message.content.filter((b) => b.type === 'text').map((b) => b.text).join('');
      // Any other stop can leave a cut-off tool call, which must not run.
      if (message.stop_reason !== 'tool_use') throw new Error(`the model stopped early (${message.stop_reason})`);
      const calls = message.content.filter((b) => b.type === 'tool_use');
      // Subagents run side by side; results go back together, in call order.
      const results = await Promise.all(calls.map((call) => (call.name === SUBAGENT_TOOL.name && helpers ? delegate(run, call) : useTool(run, call, agent))));
      messages.push({ role: 'user', content: results });
    }
    throw new Error(`stopped after ${steps} steps (change this on Settings)`);
  }

  async function useTool({ onEvent }, call, agent) {
    const result = { type: 'tool_result', tool_use_id: call.id };
    onEvent({ type: 'tool', agent, name: call.name, arg: call.input?.path ?? call.input?.text ?? '' });
    try {
      const tool = tools.find((t) => t.name === call.name);
      if (!tool) throw new Error('unknown tool');
      result.content = await tool.run(tool.parse(call.input));
    } catch (err) {
      Object.assign(result, { content: err.message, is_error: true });
    }
    onEvent({ type: 'result', agent, ok: !result.is_error, text: result.is_error ? result.content : `${result.content.split('\n').length} lines` });
    return result;
  }

  async function delegate(run, call) {
    const { name, task } = call.input ?? {};
    const result = { type: 'tool_result', tool_use_id: call.id };
    try {
      if (typeof name !== 'string' || typeof task !== 'string' || !task) throw new Error('name and task are required');
      if (++run.started > MAX_SUBAGENTS) throw new Error(`limit of ${MAX_SUBAGENTS} subagents per reply reached`);
      run.onEvent({ type: 'tool', name: 'subagent', arg: name });
      result.content = await loop(run, [{ role: 'user', content: task }], name.slice(0, 30)) || '(no report)';
      run.onEvent({ type: 'result', agent: name, ok: true, text: 'finished' });
    } catch (err) {
      if (run.signal?.aborted) throw err;
      Object.assign(result, { content: err.message, is_error: true });
      run.onEvent({ type: 'result', agent: String(name ?? 'subagent'), ok: false, text: err.message });
    }
    return result;
  }

  return {
    get history() { return history; },
    // A new array, so a reply still unwinding cannot write into the new conversation.
    clear: () => { history = []; },
    // Settings are fixed for the whole turn. A turn that fails or is stopped is dropped whole.
    async send(text, onEvent, signal, prefs = {}) {
      const run = { model: 'claude-opus-5-6', effort: 'high', steps: 25, subagents: true, ...prefs, onEvent, signal, started: 0 };
      if (prefs.customModel) run.model = prefs.customModel;
      run.client = fixedClient ?? createClient(prefs);
      const messages = history;
      const mark = messages.length;
      messages.push({ role: 'user', content: text });
      try {
        await loop(run, messages, null);
      } catch (err) {
        messages.length = mark;
        throw err;
      }
    },
  };
}
