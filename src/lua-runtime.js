const MAX_STEPS = 100_000;
const MAX_OUTPUT_BYTES = 1_048_576;

class LuaSyntaxError extends Error {}
class LuaRuntimeError extends Error {}
class LuaReturn { constructor(values) { this.values = values; } }
class LuaBreak {}
class LuaExit { constructor(status) { this.status = status; } }

function lex(source) {
  if (typeof source !== 'string' || Buffer.byteLength(source, 'utf8') > MAX_OUTPUT_BYTES)
    throw new LuaSyntaxError('Lua source is too large');
  const tokens = [];
  let index = 0;
  let line = 1;
  const push = (type, value, tokenLine = line) => tokens.push({ type, value, line: tokenLine });
  const advance = (count = 1) => {
    for (let n = 0; n < count; n++) if (source[index++] === '\n') line++;
  };
  while (index < source.length) {
    const char = source[index];
    if (/\s/.test(char)) { advance(); continue; }
    if (source.startsWith('--', index)) {
      if (source.startsWith('--[[', index)) {
        advance(4);
        const end = source.indexOf(']]', index);
        if (end < 0) throw new LuaSyntaxError(`Unclosed long comment at line ${line}`);
        advance(end + 2 - index);
      } else {
        while (index < source.length && source[index] !== '\n') advance();
      }
      continue;
    }
    const tokenLine = line;
    if (source.startsWith('[[', index)) {
      advance(2);
      const end = source.indexOf(']]', index);
      if (end < 0) throw new LuaSyntaxError(`Unclosed long string at line ${tokenLine}`);
      let value = source.slice(index, end);
      if (value.startsWith('\n')) value = value.slice(1);
      advance(end + 2 - index);
      push('string', value, tokenLine);
      continue;
    }
    if (char === '"' || char === "'") {
      const quote = char;
      advance();
      let value = '';
      let closed = false;
      while (index < source.length) {
        const current = source[index];
        if (current === quote) { advance(); closed = true; break; }
        if (current === '\n' || current === '\r') throw new LuaSyntaxError(`Newline in string at line ${line}`);
        if (current !== '\\') { value += current; advance(); continue; }
        advance();
        if (index >= source.length) break;
        const escaped = source[index];
        const simple = { a: '\x07', b: '\b', f: '\f', n: '\n', r: '\r', t: '\t', v: '\x0b', '\\': '\\', '"': '"', "'": "'" };
        if (Object.hasOwn(simple, escaped)) { value += simple[escaped]; advance(); continue; }
        if (escaped === 'z') {
          advance();
          while (index < source.length && /\s/.test(source[index])) advance();
          continue;
        }
        if (escaped === 'x' && /^[\da-fA-F]{2}$/.test(source.slice(index + 1, index + 3))) {
          value += String.fromCharCode(parseInt(source.slice(index + 1, index + 3), 16));
          advance(3);
          continue;
        }
        if (/\d/.test(escaped)) {
          const digits = source.slice(index).match(/^\d{1,3}/)[0];
          value += String.fromCharCode(Number(digits) & 255);
          advance(digits.length);
          continue;
        }
        if (escaped === '\n') { value += '\n'; advance(); continue; }
        value += escaped;
        advance();
      }
      if (!closed) throw new LuaSyntaxError(`Unclosed string at line ${tokenLine}`);
      push('string', value, tokenLine);
      continue;
    }
    if (/[A-Za-z_]/.test(char)) {
      const value = source.slice(index).match(/^[A-Za-z_][A-Za-z0-9_]*/)[0];
      advance(value.length);
      push('identifier', value, tokenLine);
      continue;
    }
    if (/\d/.test(char) || (char === '.' && /\d/.test(source[index + 1] || ''))) {
      let value = '';
      if (source.startsWith('0x', index) || source.startsWith('0X', index)) {
        const match = source.slice(index).match(/^0[xX][\da-fA-F]+/);
        if (!match) throw new LuaSyntaxError(`Invalid number at line ${line}`);
        value = match[0];
      } else {
        const match = source.slice(index).match(/^(?:\d+\.\d*|\.\d+|\d+)(?:[eE][+-]?\d+)?/);
        if (!match) throw new LuaSyntaxError(`Invalid number at line ${line}`);
        value = match[0];
        if (value.endsWith('.') && source[index + value.length] === '.') value = value.slice(0, -1);
      }
      advance(value.length);
      push('number', value, tokenLine);
      continue;
    }
    const operator = ['...', '==', '~=', '<=', '>=', '..', '//', '<<', '>>'].find((value) => source.startsWith(value, index));
    if (operator) { advance(operator.length); push('symbol', operator, tokenLine); continue; }
    if ('+-*/%^#=<>.,:;(){}[]'.includes(char)) { advance(); push('symbol', char, tokenLine); continue; }
    throw new LuaSyntaxError(`Unsupported character at line ${line}`);
  }
  tokens.push({ type: 'eof', value: '<eof>', line });
  return tokens;
}

const PRECEDENCE = new Map([
  ['or', 1], ['and', 2], ['==', 3], ['~=', 3], ['<', 3], ['<=', 3], ['>', 3], ['>=', 3],
  ['..', 4], ['+', 5], ['-', 5], ['*', 6], ['/', 6], ['//', 6], ['%', 6], ['^', 8],
]);

class Parser {
  constructor(source) { this.tokens = lex(source); this.index = 0; }
  peek(offset = 0) { return this.tokens[this.index + offset] || this.tokens.at(-1); }
  take(value) { if (this.peek().value !== value) return false; this.index++; return true; }
  expect(value) {
    const token = this.peek();
    if (token.value !== value) throw new LuaSyntaxError(`Expected ${value} at line ${token.line}`);
    this.index++;
    return token;
  }
  identifier() {
    const token = this.peek();
    if (token.type !== 'identifier') throw new LuaSyntaxError(`Expected identifier at line ${token.line}`);
    this.index++;
    return token.value;
  }
  block(stops = new Set()) {
    const statements = [];
    while (this.peek().type !== 'eof' && !stops.has(this.peek().value)) {
      if (this.take(';')) continue;
      statements.push(this.statement());
      this.take(';');
    }
    return statements;
  }
  statement() {
    const token = this.peek();
    if (this.take('local')) {
      if (this.take('function')) {
        const name = this.identifier();
        const fn = this.functionBody();
        return { type: 'local-function', name, fn };
      }
      const names = [this.identifier()];
      while (this.take(',')) names.push(this.identifier());
      const values = this.take('=') ? this.expressionList() : [];
      return { type: 'local', names, values };
    }
    if (this.take('function')) {
      let target = { type: 'variable', name: this.identifier() };
      while (this.take('.')) target = { type: 'field', object: target, key: this.identifier() };
      if (this.take(':')) target = { type: 'field', object: target, key: this.identifier() };
      return { type: 'assign', targets: [target], values: [this.functionBody()] };
    }
    if (this.take('if')) {
      const branches = [];
      let condition = this.expression();
      this.expect('then');
      branches.push({ condition, body: this.block(new Set(['elseif', 'else', 'end'])) });
      while (this.take('elseif')) {
        condition = this.expression();
        this.expect('then');
        branches.push({ condition, body: this.block(new Set(['elseif', 'else', 'end'])) });
      }
      const otherwise = this.take('else') ? this.block(new Set(['end'])) : [];
      this.expect('end');
      return { type: 'if', branches, otherwise };
    }
    if (this.take('while')) {
      const condition = this.expression();
      this.expect('do');
      const body = this.block(new Set(['end']));
      this.expect('end');
      return { type: 'while', condition, body };
    }
    if (this.take('repeat')) {
      const body = this.block(new Set(['until']));
      this.expect('until');
      return { type: 'repeat', body, condition: this.expression() };
    }
    if (this.take('do')) {
      const body = this.block(new Set(['end']));
      this.expect('end');
      return { type: 'do', body };
    }
    if (this.take('for')) {
      const names = [this.identifier()];
      while (this.take(',')) names.push(this.identifier());
      if (this.take('=')) {
        const start = this.expression();
        this.expect(',');
        const limit = this.expression();
        const step = this.take(',') ? this.expression() : { type: 'literal', value: 1 };
        this.expect('do');
        const body = this.block(new Set(['end']));
        this.expect('end');
        return { type: 'for-numeric', names, start, limit, step, body };
      }
      this.expect('in');
      const values = this.expressionList();
      this.expect('do');
      const body = this.block(new Set(['end']));
      this.expect('end');
      return { type: 'for-generic', names, values, body };
    }
    if (this.take('return')) {
      const next = this.peek().value;
      const values = new Set(['end', 'else', 'elseif', 'until', ';', '<eof>']).has(next) ? [] : this.expressionList();
      return { type: 'return', values };
    }
    if (this.take('break')) return { type: 'break' };

    const first = this.prefixExpression();
    const targets = [first];
    while (this.take(',')) targets.push(this.prefixExpression());
    if (this.take('=')) return { type: 'assign', targets, values: this.expressionList() };
    if (targets.length === 1 && (first.type === 'call' || first.type === 'method-call')) return { type: 'expression', expression: first };
    throw new LuaSyntaxError(`Expected assignment or function call at line ${token.line}`);
  }
  functionBody() {
    this.expect('(');
    const params = [];
    let vararg = false;
    if (!this.take(')')) {
      if (this.take('...')) vararg = true;
      else {
        params.push(this.identifier());
        while (this.take(',')) {
          if (this.take('...')) { vararg = true; break; }
          params.push(this.identifier());
        }
      }
      this.expect(')');
    }
    const body = this.block(new Set(['end']));
    this.expect('end');
    return { type: 'function', params, vararg, body };
  }
  expressionList() {
    const values = [this.expression()];
    while (this.take(',')) values.push(this.expression());
    return values;
  }
  expression(min = 1) {
    let left = this.unary();
    while (true) {
      const op = this.peek().value;
      const precedence = PRECEDENCE.get(op);
      if (!precedence || precedence < min) break;
      this.index++;
      const rightAssociative = op === '..' || op === '^';
      const right = this.expression(precedence + (rightAssociative ? 0 : 1));
      left = { type: 'binary', op, left, right };
    }
    return left;
  }
  unary() {
    const op = this.peek().value;
    if (op === 'not' || op === '-' || op === '#') {
      this.index++;
      return { type: 'unary', op, value: this.unary() };
    }
    return this.primary();
  }
  primary() {
    const token = this.peek();
    if (token.type === 'number') { this.index++; return { type: 'literal', value: token.value.startsWith('0x') || token.value.startsWith('0X') ? parseInt(token.value, 16) : Number(token.value) }; }
    if (token.type === 'string') { this.index++; return { type: 'literal', value: token.value }; }
    if (this.take('nil')) return { type: 'literal', value: null };
    if (this.take('true')) return { type: 'literal', value: true };
    if (this.take('false')) return { type: 'literal', value: false };
    if (this.take('{')) return this.tableConstructor();
    if (this.take('function')) return this.functionBody();
    return this.prefixExpression();
  }
  prefixExpression() {
    let expression;
    if (this.peek().type === 'identifier') expression = { type: 'variable', name: this.identifier() };
    else if (this.take('(')) { expression = this.expression(); this.expect(')'); }
    else throw new LuaSyntaxError(`Expected expression at line ${this.peek().line}`);
    while (true) {
      if (this.take('.')) expression = { type: 'field', object: expression, key: this.identifier() };
      else if (this.take('[')) { const key = this.expression(); this.expect(']'); expression = { type: 'index', object: expression, key }; }
      else if (this.take(':')) {
        const method = this.identifier();
        const args = this.callArguments();
        expression = { type: 'method-call', object: expression, method, args };
      } else if (this.peek().value === '(' || this.peek().type === 'string' || this.peek().value === '{') {
        expression = { type: 'call', callee: expression, args: this.callArguments() };
      } else break;
    }
    return expression;
  }
  callArguments() {
    if (this.take('(')) {
      const args = this.peek().value === ')' ? [] : this.expressionList();
      this.expect(')');
      return args;
    }
    return [this.primary()];
  }
  tableConstructor() {
    const fields = [];
    let arrayIndex = 1;
    while (this.peek().value !== '}') {
      if (this.take('[')) {
        const key = this.expression();
        this.expect(']');
        this.expect('=');
        fields.push({ key, value: this.expression() });
      } else if (this.peek().type === 'identifier' && this.peek(1).value === '=') {
        const key = { type: 'literal', value: this.identifier() };
        this.expect('=');
        fields.push({ key, value: this.expression() });
      } else {
        fields.push({ key: { type: 'literal', value: arrayIndex++ }, value: this.expression() });
      }
      if (!this.take(',') && !this.take(';') && this.peek().value !== '}')
        throw new LuaSyntaxError(`Expected comma or } at line ${this.peek().line}`);
    }
    this.expect('}');
    return { type: 'table', fields };
  }
}

class LuaTable {
  constructor() { this.values = new Map(); }
  get(key) { return this.values.get(key); }
  set(key, value) { if (value === null || value === undefined) this.values.delete(key); else this.values.set(key, value); }
  entries() { return [...this.values.entries()]; }
  length() { let n = 0; while (this.values.has(n + 1)) n++; return n; }
}

class Environment {
  constructor(parent = null) { this.parent = parent; this.values = new Map(); }
  declare(name, value) { this.values.set(name, value); }
  hasLocal(name) { return this.values.has(name); }
  get(name) {
    if (this.values.has(name)) return this.values.get(name);
    return this.parent ? this.parent.get(name) : null;
  }
  assign(name, value) {
    if (this.values.has(name)) this.values.set(name, value);
    else if (this.parent) this.parent.assign(name, value);
    else this.values.set(name, value);
  }
}

function isTruthy(value) { return value !== false && value !== null && value !== undefined; }
function luaString(value) {
  if (value === null || value === undefined) return 'nil';
  if (value === true) return 'true';
  if (value === false) return 'false';
  if (typeof value === 'number') return Number.isInteger(value) ? String(value) : String(value);
  if (typeof value === 'string') return value;
  if (value instanceof LuaTable) return 'table';
  if (value?.luaFunction) return 'function';
  return typeof value;
}
function luaType(value) {
  if (value === null || value === undefined) return 'nil';
  if (value instanceof LuaTable || (typeof value === 'object' && value !== null)) return 'table';
  if (value?.luaFunction || typeof value === 'function') return 'function';
  return typeof value;
}
function tableGet(object, key) {
  if (object instanceof LuaTable) return object.get(key) ?? null;
  if (object === null || object === undefined) throw new LuaRuntimeError('attempt to index a nil value');
  if ((typeof object === 'object' || typeof object === 'function') && Object.hasOwn(object, key)) return object[key];
  if (typeof object === 'string' && key === 'length') return object.length;
  return null;
}
function tableSet(object, key, value) {
  if (object instanceof LuaTable) { object.set(key, value); return; }
  if (object === null || typeof object !== 'object' || (!Object.hasOwn(object, key) && Object.getPrototypeOf(object) !== null))
    throw new LuaRuntimeError('attempt to update a protected value');
  object[key] = value;
}
function luaLength(value) {
  if (typeof value === 'string') return value.length;
  if (value instanceof LuaTable) return value.length();
  if (Array.isArray(value)) return value.length;
  throw new LuaRuntimeError('attempt to get length of a non-table value');
}
function entriesFor(value, arrayOnly = false) {
  if (value instanceof LuaTable) {
    const entries = value.entries();
    return arrayOnly ? entries.filter(([key]) => Number.isInteger(key) && key > 0).sort((a, b) => a[0] - b[0]) : entries;
  }
  if (Array.isArray(value)) return value.map((item, index) => [index + 1, item]);
  if (value && typeof value === 'object') return Object.entries(value);
  return [];
}
function formatString(format, values) {
  let index = 0;
  return String(format).replace(/%%|%([sdifq])/g, (match, type) => {
    if (match === '%%') return '%';
    const value = values[index++];
    if (type === 'q') return JSON.stringify(luaString(value));
    if (type === 'd' || type === 'i') return String(Math.trunc(Number(value) || 0));
    if (type === 'f') return String(Number(value) || 0);
    return luaString(value);
  });
}

function createGlobals(request, body, state) {
  const output = [];
  let outputBytes = 0;
  const append = (value) => {
    const text = String(value);
    outputBytes += Buffer.byteLength(text, 'utf8');
    if (outputBytes > MAX_OUTPUT_BYTES) throw new LuaRuntimeError('Lua output is too large');
    output.push(text);
  };
  const url = new URL(request.url);
  const headers = Object.create(null);
  for (const [name, value] of request.headers) headers[name.toLowerCase()] = value;
  const query = Object.create(null);
  for (const [key, value] of url.searchParams) {
    if (!Object.hasOwn(query, key)) query[key] = value;
    else if (Array.isArray(query[key])) query[key].push(value);
    else query[key] = [query[key], value];
  }
  const ngx = {
    status: 200,
    header: Object.assign(Object.create(null), { 'content-type': 'text/plain; charset=utf-8' }),
    var: Object.assign(Object.create(null), {
      request_uri: url.pathname + url.search,
      uri: url.pathname,
      args: url.search.slice(1),
      host: request.headers.get('host') || url.host,
      remote_addr: request.headers.get('x-forwarded-for') || '',
      request_method: request.method,
    }),
    ctx: Object.create(null),
    HTTP_OK: 200, HTTP_CREATED: 201, HTTP_NO_CONTENT: 204, HTTP_BAD_REQUEST: 400,
    HTTP_FORBIDDEN: 403, HTTP_NOT_FOUND: 404, HTTP_TOO_MANY_REQUESTS: 429,
    HTTP_INTERNAL_SERVER_ERROR: 500, HTTP_SERVICE_UNAVAILABLE: 503,
  };
  const say = (...values) => append(values.map(luaString).join('\t') + '\n');
  const req = {
    get_method: () => request.method,
    get_headers: () => headers,
    get_body_data: () => body.toString('utf8') || null,
    get_body_file: () => null,
    read_body: () => null,
    get_uri_args: () => query,
  };
  ngx.req = req;
  ngx.say = say;
  ngx.print = (...values) => append(values.map(luaString).join(''));
  ngx.exit = (status) => { throw new LuaExit(Number(status) || Number(ngx.status) || 200); };
  ngx.log = () => null;
  ngx.DEBUG = 0; ngx.INFO = 1; ngx.NOTICE = 2; ngx.WARN = 3; ngx.ERR = 4; ngx.CRIT = 5; ngx.ALERT = 6; ngx.EMERG = 7;
  const globals = new Environment();
  const builtins = {
    ngx,
    print: say,
    tostring: luaString,
    tonumber: (value, base = 10) => {
      if (typeof value === 'number') return value;
      const parsed = base === 10 ? Number(value) : parseInt(String(value), Number(base));
      return Number.isFinite(parsed) ? parsed : null;
    },
    type: luaType,
    assert: (condition, message = 'assertion failed!') => { if (!isTruthy(condition)) throw new LuaRuntimeError(luaString(message)); return condition; },
    error: (message = 'Lua error') => { throw new LuaRuntimeError(luaString(message)); },
    pairs: (value) => entriesFor(value),
    ipairs: (value) => entriesFor(value, true),
    select: (index, ...values) => index === '#' ? values.length : values.slice(Number(index) - 1),
    string: {
      lower: (value) => luaString(value).toLowerCase(),
      upper: (value) => luaString(value).toUpperCase(),
      len: (value) => luaString(value).length,
      sub: (value, start, end) => {
        const text = luaString(value);
        let from = Number(start) || 1;
        let to = end === undefined || end === null ? text.length : Number(end);
        if (from < 0) from = text.length + from + 1;
        if (to < 0) to = text.length + to + 1;
        return text.slice(Math.max(0, from - 1), Math.max(0, to));
      },
      find: (value, needle, start = 1) => {
        const at = luaString(value).indexOf(luaString(needle), Math.max(0, Number(start) - 1));
        return at < 0 ? null : at + 1;
      },
      format: formatString,
    },
    table: {
      concat: (value, separator = '', start = 1, end) => {
        const length = luaLength(value);
        const last = end === undefined || end === null ? length : Math.min(length, Number(end));
        const items = [];
        for (let index = Math.max(1, Number(start) || 1); index <= last; index++) items.push(luaString(tableGet(value, index)));
        return items.join(luaString(separator));
      },
      insert: (value, position, item) => { const index = item === undefined ? luaLength(value) + 1 : Number(position); const toInsert = item === undefined ? position : item; if (!(value instanceof LuaTable)) throw new LuaRuntimeError('table.insert expects a Lua table'); for (let cursor = value.length() + 1; cursor > index; cursor--) value.set(cursor, value.get(cursor - 1)); value.set(index, toInsert); return null; },
      remove: (value, position = luaLength(value)) => { if (!(value instanceof LuaTable)) throw new LuaRuntimeError('table.remove expects a Lua table'); const index = Number(position); const removed = value.get(index); for (let cursor = index; cursor < value.length(); cursor++) value.set(cursor, value.get(cursor + 1)); value.set(value.length(), null); return removed ?? null; },
    },
    math: {
      abs: Math.abs, ceil: Math.ceil, floor: Math.floor, max: Math.max, min: Math.min,
      sqrt: Math.sqrt, sin: Math.sin, cos: Math.cos, tan: Math.tan,
      pi: Math.PI, huge: Infinity,
    },
  };
  for (const [name, value] of Object.entries(builtins)) globals.declare(name, value);
  return { globals, ngx, output, get outputBytes() { return outputBytes; }, append, state };
}

function callFunction(fn, args, state) {
  state.tick();
  if (typeof fn === 'function') return fn(...args);
  if (!fn || fn.kind !== 'lua-function') throw new LuaRuntimeError('attempt to call a non-function value');
  const environment = new Environment(fn.closure);
  fn.params.forEach((name, index) => environment.declare(name, args[index] ?? null));
  if (fn.vararg) environment.declare('arg', new LuaTable());
  try { executeBlock(fn.body, environment, state); } catch (signal) {
    if (signal instanceof LuaReturn) return signal.values[0] ?? null;
    throw signal;
  }
  return null;
}

function evaluate(node, environment, state) {
  state.tick();
  switch (node.type) {
    case 'literal': return node.value;
    case 'variable': return environment.get(node.name);
    case 'table': {
      const table = new LuaTable();
      for (const field of node.fields) table.set(evaluate(field.key, environment, state), evaluate(field.value, environment, state));
      return table;
    }
    case 'field': return tableGet(evaluate(node.object, environment, state), node.key);
    case 'index': return tableGet(evaluate(node.object, environment, state), evaluate(node.key, environment, state));
    case 'function': return { kind: 'lua-function', params: node.params, vararg: node.vararg, body: node.body, closure: environment };
    case 'call': return callFunction(evaluate(node.callee, environment, state), node.args.map((arg) => evaluate(arg, environment, state)), state);
    case 'method-call': {
      const object = evaluate(node.object, environment, state);
      return callFunction(tableGet(object, node.method), [object, ...node.args.map((arg) => evaluate(arg, environment, state))], state);
    }
    case 'unary': {
      const value = evaluate(node.value, environment, state);
      if (node.op === 'not') return !isTruthy(value);
      if (node.op === '-') return -Number(value || 0);
      if (node.op === '#') return luaLength(value);
      throw new LuaRuntimeError('unsupported unary operator');
    }
    case 'binary': {
      const left = evaluate(node.left, environment, state);
      if (node.op === 'and') return isTruthy(left) ? evaluate(node.right, environment, state) : left;
      if (node.op === 'or') return isTruthy(left) ? left : evaluate(node.right, environment, state);
      const right = evaluate(node.right, environment, state);
      switch (node.op) {
        case '==': return left === right;
        case '~=': return left !== right;
        case '<': return left < right;
        case '<=': return left <= right;
        case '>': return left > right;
        case '>=': return left >= right;
        case '..': return luaString(left) + luaString(right);
        case '+': return Number(left) + Number(right);
        case '-': return Number(left) - Number(right);
        case '*': return Number(left) * Number(right);
        case '/': return Number(left) / Number(right);
        case '//': return Math.floor(Number(left) / Number(right));
        case '%': return Number(left) % Number(right);
        case '^': return Number(left) ** Number(right);
        default: throw new LuaRuntimeError('unsupported binary operator');
      }
    }
    default: throw new LuaRuntimeError('unsupported Lua expression');
  }
}

function assign(target, value, environment, state) {
  state.tick();
  if (target.type === 'variable') { environment.assign(target.name, value); return; }
  if (target.type === 'field') { tableSet(evaluate(target.object, environment, state), target.key, value); return; }
  if (target.type === 'index') { tableSet(evaluate(target.object, environment, state), evaluate(target.key, environment, state), value); return; }
  throw new LuaRuntimeError('invalid assignment target');
}

function executeBlock(statements, environment, state) {
  for (const statement of statements) executeStatement(statement, environment, state);
}

function executeStatement(statement, environment, state) {
  state.tick();
  switch (statement.type) {
    case 'local': {
      const values = statement.values.map((value) => evaluate(value, environment, state));
      statement.names.forEach((name, index) => environment.declare(name, values[index] ?? null));
      return;
    }
    case 'local-function': {
      const fn = { kind: 'lua-function', params: statement.fn.params, vararg: statement.fn.vararg, body: statement.fn.body, closure: environment };
      environment.declare(statement.name, fn);
      return;
    }
    case 'assign': {
      const values = statement.values.map((value) => evaluate(value, environment, state));
      statement.targets.forEach((target, index) => assign(target, values[index] ?? null, environment, state));
      return;
    }
    case 'expression': evaluate(statement.expression, environment, state); return;
    case 'return': throw new LuaReturn(statement.values.map((value) => evaluate(value, environment, state)));
    case 'break': throw new LuaBreak();
    case 'if': {
      for (const branch of statement.branches) if (isTruthy(evaluate(branch.condition, environment, state))) {
        executeBlock(branch.body, new Environment(environment), state);
        return;
      }
      executeBlock(statement.otherwise, new Environment(environment), state);
      return;
    }
    case 'do': executeBlock(statement.body, new Environment(environment), state); return;
    case 'while': {
      while (isTruthy(evaluate(statement.condition, environment, state))) {
        state.tick();
        try { executeBlock(statement.body, new Environment(environment), state); }
        catch (signal) { if (signal instanceof LuaBreak) break; throw signal; }
      }
      return;
    }
    case 'repeat': {
      for (;;) {
        state.tick();
        const scope = new Environment(environment);
        try { executeBlock(statement.body, scope, state); }
        catch (signal) { if (signal instanceof LuaBreak) break; throw signal; }
        if (isTruthy(evaluate(statement.condition, scope, state))) break;
      }
      return;
    }
    case 'for-numeric': {
      const start = Number(evaluate(statement.start, environment, state));
      const limit = Number(evaluate(statement.limit, environment, state));
      const step = Number(evaluate(statement.step, environment, state));
      if (!Number.isFinite(start) || !Number.isFinite(limit) || !Number.isFinite(step) || step === 0) throw new LuaRuntimeError('invalid numeric for loop');
      for (let value = start; step > 0 ? value <= limit : value >= limit; value += step) {
        state.tick();
        const scope = new Environment(environment);
        scope.declare(statement.names[0], value);
        try { executeBlock(statement.body, scope, state); }
        catch (signal) { if (signal instanceof LuaBreak) break; throw signal; }
      }
      return;
    }
    case 'for-generic': {
      const values = statement.values.map((value) => evaluate(value, environment, state));
      const iterator = values[0];
      const rows = Array.isArray(iterator) ? iterator : [];
      for (const row of rows) {
        state.tick();
        const scope = new Environment(environment);
        const items = Array.isArray(row) ? row : [row];
        statement.names.forEach((name, index) => scope.declare(name, items[index] ?? null));
        try { executeBlock(statement.body, scope, state); }
        catch (signal) { if (signal instanceof LuaBreak) break; throw signal; }
      }
      return;
    }
    default: throw new LuaRuntimeError('unsupported Lua statement');
  }
}

export function executeLua(source, request, body = Buffer.alloc(0), { timeoutMs = 50, maxSteps = MAX_STEPS } = {}) {
  const program = new Parser(source).block();
  const deadline = Date.now() + timeoutMs;
  const state = { steps: 0, tick() { if (++this.steps > maxSteps || Date.now() > deadline) throw new LuaRuntimeError('Lua execution limit exceeded'); } };
  const runtime = createGlobals(request, body, state);
  let status = 200;
  try { executeBlock(program, runtime.globals, state); }
  catch (signal) {
    if (signal instanceof LuaExit) status = signal.status;
    else if (signal instanceof LuaReturn) status = Number(runtime.ngx.status) || 200;
    else throw signal;
  }
  status = Number(runtime.ngx.status) || status;
  if (!Number.isInteger(status) || status < 200 || status > 599) status = 500;
  const headers = new Headers({ 'cache-control': 'no-store' });
  for (const [name, value] of Object.entries(runtime.ngx.header)) {
    if (typeof name === 'string' && typeof value === 'string' && !/[\r\n]/.test(name) && !/[\r\n]/.test(value)) {
      try { headers.set(name, value); } catch { /* Ignore invalid Lua response headers. */ }
    }
  }
  const responseBody = runtime.output.join('');
  return new Response(status === 204 || status === 304 ? null : responseBody, { status, headers });
}