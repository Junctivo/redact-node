import { RedactionAction, MaskShape } from "./model.js";

/**
 * One node of the compiled body-rule trie (SPEC-cert-gateway-architecture §5.2).
 * The JSONPath subset maps onto three edge kinds:
 * - `children` — child segment (`.name` / `['name']`);
 * - `anyIndex` — wildcard array index (`[*]`);
 * - `descendant` — recursive descent (`..`): the child node has `isDescendant`
 *   set and stays active at every depth below the point it was entered (the
 *   matcher keeps it in the active set instead of a structural self-loop, so the
 *   trie stays acyclic and serializable).
 *
 * A node with `action` ≠ None (or `isFreetext`) is a rule terminal; interior
 * nodes carry no behavior. Port of `TrieNode.cs`.
 */
export class TrieNode {
  children: Map<string, TrieNode> = new Map();
  anyIndex: TrieNode | null = null;
  descendant: TrieNode | null = null;
  isDescendant = false;
  action: RedactionAction = RedactionAction.None;
  mask: MaskShape = MaskShape.Full;
  /** Declared `freetext.fields` terminal — detector scan with hash replacement. */
  isFreetext = false;
  /** Recorded for the S2.1 publish-gate redaction-compatibility check; no gateway behavior. */
  assertable = false;

  get hasEdges(): boolean {
    return this.children.size > 0 || this.anyIndex !== null || this.descendant !== null;
  }
}
