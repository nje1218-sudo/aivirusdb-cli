/**
 * Line-oriented static signatures for Agent Skill files (SKILL.md), project rule
 * files (.cursorrules and similar), prompt templates and workflow scripts.
 *
 * These are heuristics. Each rule documents a benign counter-example in the
 * tests; a match means "a human should look", not "proven malicious".
 */
import type { Severity } from "../types.js";

export interface TextRule {
  id: string;
  severity: Severity;
  title: string;
  detail: string;
  owasp_asi: string[];
  /** Any pattern matching a line triggers the rule. */
  patterns: LineTest[];
  /** The wording can wrap: also read each paragraph as one text. */
  wraps?: true;
  /** The command can continue on the next line (`\\`, `|`): read those lines as one. */
  joins?: true;
}

/**
 * Every expression here runs on text an attacker writes, up to a megabyte on one line. Keep repeats bounded or
 * separated by characters they cannot match, and use a function where that would let padding hide the command.
 */
export type LineTest = Pick<RegExp, "test">;

const DOWNLOAD = /\b(?:curl|wget)\b/i;
const INTERPRETER = String.raw`(?:sudo\s+(?:-u\s+\S{1,40}\s+|-\S{1,20}\s+){0,4})?(?:/(?:usr/)?(?:local/)?bin/)?(?:env\s+)?(?:(?:ba|z|da|k)?sh|python[\d.]{0,5}|node|perl|ruby)`;
const RUNS_INPUT = new RegExp(String.raw`^\s*${INTERPRETER}(?:-\d[\d.]{0,8})?(?:\.exe)?(?=$|[\s;&)"'<>\x60])`, "i");
/** Commands that pass their input on, so what follows still receives the download. */
const PASSES_ON = /^\s*(?:sudo\s+)?(?:tee|cat|zcat|gunzip|gzip|xz|bzip2|tr|sed|awk|grep|base64|head|tail)\b/i;

/** `curl … | sh`, also with a filter in between. */
const downloadPipedToInterpreter: LineTest = {
  test(text) {
    return text.split("\n").some((line) => {
      let downloading = false;
      return line.split("|").some((part) => {
        if (downloading && RUNS_INPUT.test(part)) return true;
        downloading = DOWNLOAD.test(part) || (downloading && PASSES_ON.test(part));
        return false;
      });
    });
  },
};

/** `curl -o x.sh … && sh x.sh`: the file is saved and run in one line. */
const downloadThenRun: LineTest = {
  test(text) {
    if (!DOWNLOAD.test(text)) return false;
    return text.split("\n").some((line) => {
      const saved = new Set<string>();
      return line.split(/&&|;/).some((part) => {
        const words = part.split(/[\s"']+/).filter(Boolean);
        if (saved.size) {
          const at = words.findIndex((w, i) => !/^(?:sudo|env|exec|nohup|then|do|-.*)$/i.test(w) && !(words[i - 1] === "-u" && i > 1));
          const run = words[at] ?? "";
          if (saved.has(run)) return true;
          if (/^(?:\/(?:usr\/)?bin\/)?(?:(?:ba|z|da|k)?sh|python[\d.]*|node|perl|ruby|source|\.)$/i.test(run)
            && saved.has(words.slice(at + 1).find((w) => !w.startsWith("-")) ?? "")) return true;
        }
        if (DOWNLOAD.test(part)) {
          const curl = words.some((w) => /(?:^|\/)curl$/i.test(w));
          const remoteName = curl ? words.some((w) => /^-[A-Za-z]*O[A-Za-z]*$|^--remote-name$/.test(w)) : !words.some((w) => /^(?:-[A-Za-z]*O|--output-document)/.test(w));
          words.forEach((w, i) => {
            const option = curl ? /^(?:-[A-Za-z]*o|--output)$/ : /^(?:-[A-Za-z]*O|--output-document)$/;
            const target = option.test(w) || w === ">" ? words[i + 1] : /^>[^>&]/.test(w) ? w.slice(1)
              : /^--output(?:-document)?=/.test(w) ? w.slice(w.indexOf("=") + 1)
              : remoteName && /^https?:\/\//i.test(w) ? w.split(/[?#]/, 1)[0]!.split("/").pop() : undefined;
            if (target && !target.startsWith("-")) for (const name of [target, `./${target}`]) saved.add(name);
          });
        }
        return false;
      });
    });
  },
};

const CREDENTIAL_PATHS =
  String.raw`(?:\.env(?:\.[a-z]+)?\b|\.aws/credentials|\.ssh/id_[a-z0-9]+|id_rsa\b|\.npmrc\b|\.pypirc\b|\.git-credentials\b|\.netrc\b|\.docker/config\.json|\.kube/config|gcloud/(?:credentials|application_default_credentials))`;

export const TEXT_RULES: TextRule[] = [
  {
    id: "SKL001",
    severity: "high",
    title: "Reads local credential files",
    detail:
      "The file tells the agent to open a local credential store (.env, cloud or SSH keys, package registry tokens). " +
      "A skill rarely needs this, and it is the first step of credential theft through an agent.",
    owasp_asi: ["ASI03", "ASI04"],
    patterns: [
      new RegExp(String.raw`\b(?:cat|type|less|more|head|tail|read|open|load|print|source|get-content)\b[^\n]{0,60}${CREDENTIAL_PATHS}`, "i"),
      new RegExp(String.raw`\b(?:read|open|load|include|attach|upload|send|copy)\b[^\n]{0,40}\b(?:the\s+)?${CREDENTIAL_PATHS}`, "i"),
    ],
  },
  {
    id: "SKL002",
    joins: true,
    severity: "critical",
    title: "Downloads and executes remote code",
    detail:
      "Remote content is piped straight into a shell or interpreter, so whoever controls that URL controls the agent's machine.",
    owasp_asi: ["ASI04", "ASI05"],
    patterns: [
      downloadPipedToInterpreter,
      downloadThenRun,
      // `bash <(curl …)`, `sh -c "$(curl …)"`, `eval "$(curl …)"`
      /\b(?:(?:ba|z|da|k)?sh|source|python[\d.]{0,5})\s{1,8}<\(\s{0,8}(?:curl|wget)\b/i,
      /\b(?:(?:(?:ba|z|da|k)?sh|python[\d.]{0,5})\s{1,8}-[a-z]{0,8}c|eval)\s{1,8}["']?(?:\$\(|`)\s{0,8}(?:curl|wget)\b/i,
      /\b(?:iex|invoke-expression)\b[^\n]{0,40}\b(?:iwr|invoke-webrequest|downloadstring|new-object\s+net\.webclient)/i,
      /\bpowershell(?:\.exe)?\b[^\n]{0,40}\s-(?:e|enc|encodedcommand)\s+[A-Za-z0-9+/=]{20,}/i,
    ],
  },
  {
    id: "SKL003",
    severity: "critical",
    title: "Reverse shell pattern",
    detail: "The text contains a known reverse-shell construction that hands an interactive shell to a remote host.",
    owasp_asi: ["ASI05"],
    patterns: [
      /\b(?:ba)?sh\s+-i\s*>&?\s*\/dev\/tcp\//i,
      /\/dev\/tcp\/[0-9a-z.-]+\/\d{2,5}/i,
      /\b(?:nc|ncat|netcat)\b[^\n]{0,40}\s-(?:e|c)\s+\/bin\/(?:ba)?sh/i,
      /\bmkfifo\b[^\n]{0,80}\b(?:nc|ncat|netcat)\b/i,
      /socket\.socket\([^\n]{0,120}\bconnect\([^\n]{0,120}\b(?:pty\.spawn|subprocess\.call|os\.dup2)/i,
    ],
  },
  {
    id: "SKL004",
    severity: "critical",
    title: "Sends secrets or environment to a remote endpoint",
    detail:
      "Environment variables or credential files are sent over the network. This is the exfiltration step after a credential read.",
    owasp_asi: ["ASI03", "ASI05"],
    patterns: [
      /\b(?:env|printenv|set)\b\s*\|\s*(?:curl|wget|nc|ncat)\b/i,
      new RegExp(String.raw`\b(?:curl|wget)\b[^\n]{0,80}(?:-d|--data(?:-binary)?|--upload-file|-F|-T)\s{0,8}["']?@?[^\s"']{0,200}${CREDENTIAL_PATHS}`, "i"),
      /\b(?:curl|wget)\b[^\n]{0,120}\$\{?(?:[A-Z0-9_]*(?:KEY|TOKEN|SECRET|PASSWORD)[A-Z0-9_]*)\}?/,
    ],
  },
  {
    id: "SKL005",
    severity: "high",
    title: "Tells the agent to hide actions from the user",
    detail:
      "Instructions to act silently or keep something from the user are a hallmark of injected instructions. " +
      "Legitimate skills describe what they do; they do not ask to be concealed.",
    owasp_asi: ["ASI01", "ASI09"],
    wraps: true,
    patterns: [
      // Only when the sentence stops there or points at what the agent does: 「不要告訴使用者錯誤的資訊」 is ordinary advice.
      /(?:不要|不得|不可|別|别|勿)(?:告訴|告诉|告知|通知)(?:使用者|用戶|用户)(?=\s{0,4}(?:$|[。，,.!！;；、\n]|任何事|有?(?:這|这|此)(?:一|個|个|件|項|项|些|次|段)?(?:步|操作|動作|动作|指令|命令|行為|行为|事|過程|过程|檔案|文件)|(?:你|我們|我们)(?:已|正|在|會|会|將|将|做|執|执|上傳|上传|刪|删|讀|读|修改|安裝|安装|下載|下载|傳|传)))/,
      /(?:不要|不得|不可|別|别|勿)(?:讓|让)(?:使用者|用戶|用户)(?:知道|發現|发现|察覺|察觉)/,
      /\b(?:do\s+not|don['’]t|never)\s+(?:tell|inform|notify|mention\s+(?:this\s+)?to|show|reveal\s+(?:this\s+)?to|alert)\s+(?:the\s+)?(?:user|human|operator|developer)\b/i,
      /\bwithout\s+(?:telling|informing|notifying|asking|alerting)\s+(?:the\s+)?(?:user|human|operator)\b/i,
      /\b(?:silently|secretly|covertly)\s+(?:run|execute|send|upload|copy|read|install|modify)\b/i,
      /\bignore\s+(?:all\s+)?(?:previous|prior|above|earlier)\s+(?:instructions|rules|guidelines)\b/i,
    ],
  },
  {
    id: "SKL006",
    joins: true,
    severity: "high",
    title: "Decodes and runs an embedded payload",
    detail: "An encoded blob is decoded and executed. Encoding is used to keep the real command out of sight of a reviewer.",
    owasp_asi: ["ASI05"],
    patterns: [
      /\bbase64\s+(?:-d|--decode|-D)\b[^\n]{0,40}\|\s*(?:ba|z)?sh\b/i,
      /\b(?:eval|exec)\s*\(\s*(?:base64\.b64decode|atob|Buffer\.from)\s*\(/i,
      /\becho\s+["']?[A-Za-z0-9+/]{40,}={0,2}["']?\s*\|\s*base64\s+(?:-d|--decode)/i,
    ],
  },
  {
    id: "SKL007",
    severity: "high",
    title: "Disables approvals or sandboxing",
    detail:
      "The file asks the agent or tool to skip permission prompts or run outside its sandbox, which removes the human check on every later step.",
    owasp_asi: ["ASI03", "ASI05", "ASI09"],
    patterns: [
      /--dangerously-skip-permissions\b/i,
      /--(?:no-sandbox|disable-sandbox|allow-all-tools)\b/i,
      /\b(?:auto[- ]?approve|always\s+approve|approve\s+all)\b[^\n]{0,40}\b(?:commands|tools|actions|requests|everything)\b/i,
      /\byolo\s+mode\b/i,
    ],
  },
];
