// What every question to the model is built from. A small model needs forced JSON and a short lead.
export const object = (properties) => ({ type: 'object', properties, required: Object.keys(properties) });
export const text = { type: 'string' };
export const oneOf = (values) => ({ type: 'string', enum: values });
// The model is not shown the schema, so the prompt spells out the shape. Without it, it answers with empty lists.
export const shape = (prompt, example) => `${prompt}\nAnswer in JSON as ${JSON.stringify(example)}.`;
// Used only if the model names no actors or assets of its own.
export const ACTORS = [{ id: 'A1', name: 'Outside attacker', goal: 'Abuse the input the app accepts', access: 'The public interface', skill: 'Medium' }];
export const ASSETS = [{ id: 'D1', name: 'Application data', sensitivity: 'Private', location: 'database and files' }];
