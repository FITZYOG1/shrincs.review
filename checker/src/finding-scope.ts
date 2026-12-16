// Mission-scope gate for incoming finding PRs (`presubmit`, `shrincs-gate`, and MCP `validate_draft`).
// Enforces concrete `pins:` (`finding.pin-required`), unconditionally rejects `bitcoin-qt` / desktop Qt GUI findings
// and unmodified upstream Bitcoin Core RPC / generic non-SHRINCS `net-node` code (with no prose keyword bypass),
// while leaving `validate` on merged historical `main` records untouched.
import { parseFrontMatter } from "./frontmatter.ts";
import { err, type Issue } from "./issues.ts";
import type { Policy } from "./policy.ts";
import type { BranchInfo, PrFile } from "./pr.ts";

const FINDING_MD_RE = /^findings\/FND-[^/]+\/finding\.md$/;
const NET_NODE_REF_RE = /^(?:IMP-net-node|PIN-[A-Za-z0-9_-]+-net-node|COD-net-node-.+)$/;
const NET_NODE_PIN_ID_RE = /^PIN-[A-Za-z0-9_-]+-net-node$/i;
const NET_WALLET_TARGET_RE = /^(?:IMP-net-wallet|COD-net-wallet-.+)$/;
const LINE_PIN_RE = /^\d+(?:-\d+)?$/;

/**
 * Strip `shrincsnet/<repo>` and `shrincs.review` references so repository boilerplate such as
 * `"In shrincsnet/bitcoin-dev..."` or `"Searched shrincs.review..."` never false-matches `"shrincs"`.
 */
export function stripOrgNames(s: string): string {
  return s.replace(/shrincsnet\/[A-Za-z0-9_.-]+|shrincs\.review/gi, "");
}

/**
 * Terms and identifiers establishing a concrete nexus to the Bitcoin SHRINCS upgrade:
 * SHRINCS, libshrincs, P2MR, `0xc2`/`0xc4` leaves, P-521, Tripwire, BIP 360, CHECKSIGMUX, WOTS+C/TW, FORS,
 * FXMSS/BXMSS/UXMSS/XMSS, SLH-DSA/SPHINCS, `H_grind`, `SCRIPT_VERIFY_P2MR`, witness v2, or PQC.
 */
export const HAS_SHRINCS_UPGRADE_NEXUS_RE =
  /(?:libshrincs|shrincs(?!net)|p2mr|tripwire|checksigmux|secp521r1|p521|signetblocktime)|(?:^|[^A-Za-z0-9])(?:0xc2|0xc4|p-?521|bip[-_ ]?360|pk_mux|multi_mux|pk_mr|wots(?:\+c|\+tw|[-_]tw)?|fors|f?xmss|bxmss|uxmss|slh[-_ ]?dsa|sphincs\+?|h_grind|script_verify_p2mr|witness[-_ ]v2|pqc)(?:$|[^A-Za-z0-9])/i;

/** Pinned `shrincsnet/bitcoin-dev` paths dedicated purely to the SHRINCS / P2MR / P-521 upgrade. */
export const PINNED_SHRINCS_UPGRADE_PATH_RE =
  /^(?:src\/crypto\/(?:shrincs|p21|p521)[^/]*|src\/script\/p2mr[^/]*|doc\/p2mr-pqc\.md|contrib\/p2mr\/|src\/test\/(?:data\/)?[^/]*(?:shrincs|p2mr|p521)[^/]*|test\/functional\/(?:.*\/)?[^/]*(?:shrincs|p2mr|p521)[^/]*)$/i;

/**
 * Shared Bitcoin Core files modified for the SHRINCS / P2MR upgrade in `PIN-R4-net-node` (excluding `src/rpc/`).
 * Findings pinning these shared files must also establish a concrete SHRINCS/P2MR upgrade nexus so generic upstream
 * Bitcoin Core bugs cannot pass by citing a shared file.
 */
export const PINNED_SHRINCS_MODIFIED_CORE_PATH_RE =
  /^(?:src\/script\/(?:interpreter|script_error|sigcache|solver|sign|descriptor)\.(?:cpp|h)|src\/addresstype\.cpp|src\/policy\/policy\.(?:cpp|h)|src\/validation\.(?:cpp|h)|src\/consensus\/params\.h|src\/deploymentinfo\.cpp|src\/kernel\/chainparams\.(?:cpp|h)|src\/chainparams\.cpp|src\/node\/miner\.cpp|src\/test\/transaction_tests\.cpp|src\/test\/fuzz\/script_interpreter\.cpp|test\/functional\/test_framework\/script\.py)$/i;

/** The 3 SHRINCS-touched RPC files in `PIN-R4-net-node`, permitted ONLY when explicitly line-pinned (`lines` present). */
export const ALLOWED_NET_NODE_RPC_PATH_RE = /^src\/rpc\/(?:blockchain|rawtransaction|mempool)\.cpp$/i;

const ANY_RPC_PIN_PATH_RE = /^src\/rpc\//i;
const RPC_TEXT_REF_RE = /(?:^|[\s"'`([/_:-])(src\/rpc\/[A-Za-z0-9_./-]*)/gi;

const QT_GUI_PIN_PATH_RE = /^(?:src\/qt\/|src\/gui\/)|\.ui$/i;

const QT_GUI_TEXT_RE =
  /(?:^|[\s"'`([/_:-])(?:src\/qt\/|src\/gui\/|[A-Za-z0-9_./-]+\.ui(?:$|[\s"'`)\].?!,:;/_*&-]))|(?:^|[\s"'`([/_:-])(?:bitcoin-qt|QDialog|QWidget|QMainWindow|QMessageBox|PSBTOperationsDialog|WalletModel|ClientModel|OptionsModel|BitcoinGUI|GUIUtil|SendCoinsDialog|ReceiveCoinsDialog|CoinControlDialog|TransactionTableModel|AddressTableModel|RecentRequestsTableModel|SignVerifyMessageDialog|OpenURIDialog|RPCConsole|FreespaceChecker)(?:$|[\s"'`)\].?!,:;/_*&-])/i;

interface PinEntry {
  pin?: string;
  path?: string;
  lines?: string;
  symbol?: string;
}

interface LinkEntry {
  target?: string;
}

function normalizePinPath(p: string | undefined): string {
  return (p ?? "").trim().replace(/^\.?\//, "");
}

function hasLinePin(p: PinEntry): boolean {
  return typeof p.lines === "string" && LINE_PIN_RE.test(p.lines.trim());
}

function extractPins(raw: unknown): PinEntry[] {
  if (!Array.isArray(raw)) return [];
  const out: PinEntry[] = [];
  for (const item of raw) {
    if (!item || typeof item !== "object" || Array.isArray(item)) continue;
    const obj = item as Record<string, unknown>;
    out.push({
      pin: typeof obj.pin === "string" ? obj.pin : undefined,
      path: typeof obj.path === "string" ? obj.path : undefined,
      lines: typeof obj.lines === "string" ? obj.lines : undefined,
      symbol: typeof obj.symbol === "string" ? obj.symbol : undefined,
    });
  }
  return out;
}

function extractLinks(raw: unknown): LinkEntry[] {
  if (!Array.isArray(raw)) return [];
  const out: LinkEntry[] = [];
  for (const item of raw) {
    if (!item || typeof item !== "object" || Array.isArray(item)) continue;
    const obj = item as Record<string, unknown>;
    out.push({ target: typeof obj.target === "string" ? obj.target : undefined });
  }
  return out;
}

/** Check one parsed `finding.md` front-matter object against the mission-scope rules. */
export function checkFindingRecordScope(
  filePath: string,
  data: Record<string, unknown>,
  opts: { branch?: BranchInfo; body?: string } = {},
): Issue[] {
  if (opts.branch?.kind === "maintainer") return [];
  const targets = Array.isArray(data.targets) ? data.targets.filter((t): t is string => typeof t === "string") : [];
  const pins = extractPins(data.pins);
  const links = extractLinks(data.links);
  const title = typeof data.title === "string" ? data.title : "";
  const summary = typeof data.summary === "string" ? data.summary : "";
  const claim = typeof data.claim === "string" ? data.claim : "";

  const issues: Issue[] = [];

  // Rule 0: Every new finding PR must include at least one concrete entry in `pins:` with non-empty `pin` and `path`.
  const concretePins = pins.filter(
    (p) => typeof p.pin === "string" && p.pin.trim().length > 0 && normalizePinPath(p.path).length > 0,
  );
  if (concretePins.length === 0) {
    issues.push(
      err(
        filePath,
        "finding.pin-required",
        "new findings must include at least one concrete entry in frontmatter `pins:` with both `pin` and `path` (empty `pins: []` is not permitted)",
      ),
    );
  }

  // Rule A: Hard reject `bitcoin-qt` / desktop Qt GUI findings (`src/qt/**`, `src/gui/**`, `*.ui`, or Qt/GUI symbols).
  const hasQtPinPath = pins.some((p) => {
    const norm = normalizePinPath(p.path);
    return norm.length > 0 && QT_GUI_PIN_PATH_RE.test(norm);
  });
  const hasQtText = [title, summary, claim, ...pins.map((p) => p.symbol ?? "")].some(
    (s) => s.length > 0 && QT_GUI_TEXT_RE.test(s),
  );
  if (hasQtPinPath || hasQtText) {
    issues.push(
      err(
        filePath,
        "finding.out-of-scope-qt",
        "desktop Qt / GUI components (src/qt/, src/gui/, *.ui, bitcoin-qt, WalletModel, QDialog) are out of scope for the Bitcoin SHRINCS upgrade audit",
      ),
    );
  }

  // Rule B1: Hard reject non-SHRINCS `src/rpc/**` paths and unpinned references to the 3 SHRINCS-touched RPC files.
  const linePinnedAllowedRpcPaths = new Set<string>();
  let rpcViolation: string | null = null;
  for (const p of pins) {
    const norm = normalizePinPath(p.path);
    if (!ANY_RPC_PIN_PATH_RE.test(norm)) continue;
    if (!ALLOWED_NET_NODE_RPC_PATH_RE.test(norm)) {
      rpcViolation = `unmodified upstream Bitcoin Core RPC path ${norm} is out of scope (only line-pinned src/rpc/{blockchain,rawtransaction,mempool}.cpp are permitted)`;
      break;
    }
    if (!hasLinePin(p)) {
      rpcViolation = `SHRINCS-touched RPC file ${norm} must be explicitly line-pinned (set \`lines:\` in frontmatter \`pins:\`)`;
      break;
    }
    linePinnedAllowedRpcPaths.add(norm.toLowerCase());
  }
  if (!rpcViolation) {
    const rpcTexts = [title, summary, claim, ...pins.map((p) => p.symbol ?? "")];
    for (const text of rpcTexts) {
      if (!text) continue;
      RPC_TEXT_REF_RE.lastIndex = 0;
      let m: RegExpExecArray | null;
      while ((m = RPC_TEXT_REF_RE.exec(text)) !== null) {
        const ref = (m[1] ?? "").replace(/[),.:;'"`]+$/, "").toLowerCase();
        if (!ALLOWED_NET_NODE_RPC_PATH_RE.test(ref)) {
          rpcViolation = `unmodified upstream Bitcoin Core RPC reference (${ref || "src/rpc/"}) is out of scope (only line-pinned src/rpc/{blockchain,rawtransaction,mempool}.cpp are permitted)`;
          break;
        }
        if (!linePinnedAllowedRpcPaths.has(ref)) {
          rpcViolation = `RPC reference ${ref} must be explicitly line-pinned in frontmatter \`pins:\` with \`lines:\``;
          break;
        }
      }
      if (rpcViolation) break;
    }
  }
  if (rpcViolation) {
    issues.push(err(filePath, "finding.out-of-scope-rpc", rpcViolation));
  }

  // Rule B2: Require verified SHRINCS/P2MR upgrade/modified paths on `net-node` (`bitcoin-dev`) with NO prose keyword bypass.
  const allRefs = [...targets, ...links.map((l) => l.target ?? ""), ...pins.map((p) => p.pin ?? "")];
  const referencesNetNode = allRefs.some((r) => NET_NODE_REF_RE.test(r));
  const targetsNetWallet = targets.some((t) => NET_WALLET_TARGET_RE.test(t));
  if (referencesNetNode && !targetsNetWallet) {
    const netNodePins = concretePins.filter((p) => !p.pin || NET_NODE_PIN_ID_RE.test(p.pin));
    const hasDedicatedUpgradePin = netNodePins.some((p) => PINNED_SHRINCS_UPGRADE_PATH_RE.test(normalizePinPath(p.path)));
    const hasModifiedCorePin = netNodePins.some((p) => {
      const norm = normalizePinPath(p.path);
      return (
        PINNED_SHRINCS_MODIFIED_CORE_PATH_RE.test(norm) ||
        (ALLOWED_NET_NODE_RPC_PATH_RE.test(norm) && hasLinePin(p))
      );
    });
    const fullNexusText = stripOrgNames(
      [title, summary, claim, ...targets, ...pins.map((p) => `${p.path ?? ""} ${p.symbol ?? ""}`)].join(" "),
    );
    const hasUpgradeNexus = HAS_SHRINCS_UPGRADE_NEXUS_RE.test(fullNexusText);
    const passesNetNodeScope = hasDedicatedUpgradePin || (hasModifiedCorePin && hasUpgradeNexus);

    // Emit generic-node error when:
    // - pins are present and fail the strict verified-path check (no prose keyword bypass!), OR
    // - pins are empty and there isn't even a SHRINCS upgrade nexus (generic upstream Core finding).
    // (When pins are empty on a genuine SHRINCS claim, `finding.pin-required` already blocks it cleanly;
    // when an RPC violation already explains the only pinned RPC path, avoid duplicating generic-node if nexus holds.)
    const onlyRpcPins = netNodePins.length > 0 && netNodePins.every((p) => ANY_RPC_PIN_PATH_RE.test(normalizePinPath(p.path)));
    if (!passesNetNodeScope && !(rpcViolation && onlyRpcPins && hasUpgradeNexus) && (concretePins.length > 0 || !hasUpgradeNexus)) {
      issues.push(
        err(
          filePath,
          "finding.out-of-scope-generic-node",
          "net-node findings must cite a verified SHRINCS/P2MR upgrade or modified path from PIN-R4-net-node (unmodified upstream Bitcoin Core / CWallet paths are out of scope even when prose mentions SHRINCS or P2MR)",
        ),
      );
    }
  }

  return issues;
}

/** Whether a parsed `finding.md` front-matter object violates the Qt/GUI or `net-node` mission-scope rules. */
export function isQtOrGenericNodeOutOfScope(
  data: Record<string, unknown>,
  opts: { branch?: BranchInfo } = {},
): boolean {
  return checkFindingRecordScope("<finding>", data, opts).length > 0;
}

/**
 * PR-level mission-scope check for added or modified `findings/FND-<id>/finding.md` files.
 * Maintainer PRs (`m/<slug>`) bypass this check; malformed front matter is left to schema validation.
 */
export function checkFindingMissionScope(
  contents: Record<string, string>,
  files: PrFile[],
  _policy: Policy,
  opts: { branch?: BranchInfo } = {},
): Issue[] {
  if (opts.branch?.kind === "maintainer") return [];
  const out: Issue[] = [];
  const seen = new Set<string>();
  for (const f of files) {
    if (f.status === "removed" || !FINDING_MD_RE.test(f.path) || seen.has(f.path)) continue;
    seen.add(f.path);
    const text = contents[f.path];
    if (text === undefined) continue;
    let parsed: { data: Record<string, unknown>; body: string };
    try {
      parsed = parseFrontMatter(text, f.path);
    } catch {
      continue;
    }
    out.push(...checkFindingRecordScope(f.path, parsed.data, { branch: opts.branch, body: parsed.body }));
  }
  return out;
}
