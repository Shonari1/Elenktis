import type { PredicateNode } from "./types.ts";

export function evalPredicate(node: PredicateNode, env: Record<string, unknown>): unknown {
  switch (node.op) {
    case "lit":
      switch (node.kind) {
        case "string":
          return node.str ?? "";
        case "int":
        case "duration":
          return node.int ?? 0;
        case "uint":
        case "size":
          return node.uint ?? 0;
        case "float":
          return node.float ?? 0;
        case "bool":
          return Boolean(node.bool);
        case "null":
          return null;
        default:
          throw new Error(`unknown literal kind ${node.kind}`);
      }
    case "ident": {
      const key = node.str ?? "";
      if (!(key in env)) throw new Error(`missing identifier ${key}`);
      return env[key];
    }
    case "member": {
      const target = node.arg ? evalPredicate(node.arg, env) : undefined;
      if (!target || typeof target !== "object") throw new Error("member access on non-object");
      return (target as Record<string, unknown>)[node.str ?? ""];
    }
    case "unary": {
      const v = node.arg ? evalPredicate(node.arg, env) : undefined;
      if (node.str === "!") return !Boolean(v);
      if (node.str === "-") return -(v as number);
      return v;
    }
    case "binary":
      return evalBinaryPredicate(node, env);
    case "call":
      return evalCallPredicate(node, env);
    default:
      throw new Error(`unsupported predicate op ${node.op}`);
  }
}

function evalBinaryPredicate(node: PredicateNode, env: Record<string, unknown>): unknown {
  const left = node.left!;
  const right = node.right!;
  if (node.str === "&&") return Boolean(evalPredicate(left, env)) && Boolean(evalPredicate(right, env));
  if (node.str === "||") return Boolean(evalPredicate(left, env)) || Boolean(evalPredicate(right, env));

  const lv = evalPredicate(left, env);
  const rv = evalPredicate(right, env);
  switch (node.str) {
    case "==":
      return lv === rv;
    case "!=":
      return lv !== rv;
    case "<":
      return (lv as number | string) < (rv as number | string);
    case "<=":
      return (lv as number | string) <= (rv as number | string);
    case ">":
      return (lv as number | string) > (rv as number | string);
    case ">=":
      return (lv as number | string) >= (rv as number | string);
    case "+":
      return (lv as number) + (rv as number);
    case "-":
      return (lv as number) - (rv as number);
    case "*":
      return (lv as number) * (rv as number);
    case "/":
      if (rv === 0) throw new Error("division by zero");
      return (lv as number) / (rv as number);
    case "%":
      if (rv === 0) throw new Error("modulo by zero");
      return (lv as number) % (rv as number);
    default:
      throw new Error(`unsupported binary op ${node.str}`);
  }
}

function evalCallPredicate(node: PredicateNode, env: Record<string, unknown>): unknown {
  const fnName = node.arg?.str ?? "";
  const args = (node.args ?? []).map((a) => evalPredicate(a, env));
  switch (fnName) {
    case "length": {
      const target = args[0];
      if (typeof target === "string") return new TextEncoder().encode(target).byteLength;
      if (Array.isArray(target)) return target.length;
      throw new Error("length expects string or array");
    }
    case "contains":
      return typeof args[0] === "string" && typeof args[1] === "string" && args[0].includes(args[1]);
    case "starts_with":
      return typeof args[0] === "string" && typeof args[1] === "string" && args[0].startsWith(args[1]);
    case "ends_with":
      return typeof args[0] === "string" && typeof args[1] === "string" && args[0].endsWith(args[1]);
    default:
      throw new Error(`unsupported predicate function ${fnName}`);
  }
}
