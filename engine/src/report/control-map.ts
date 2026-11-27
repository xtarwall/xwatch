/**
 * Control map for the evidence pack (tracker P1-03).
 *
 * Each section of an evidence pack points at the controls it is EVIDENCE
 * RELEVANT TO. It never says a control is met: only an auditor forms that view.
 *
 * Every id and title below was checked against a public source on 26 Nov 2026
 * (see CONTROL_SOURCES). A control that could not be checked is left out.
 *  - SOC 2: AICPA TSP section 100, "2017 Trust Services Criteria for Security,
 *    Availability, Processing Integrity, Confidentiality, and Privacy (With
 *    Revised Points of Focus — 2022)". The criterion text is quoted from the
 *    AICPA's own comment letter to the SEC (file S7-09-22), which reproduces
 *    TSP section 100; the AICPA download page (login required) is the canonical
 *    copy. Criteria have no short titles: `title` is the criterion text.
 *    A 2027 revision was in exposure draft; this map is pinned to the 2017 set.
 *  - ISO/IEC 27001:2022 Annex A: ids and titles from the table of contents of
 *    the official ISO/IEC 27002:2022 preview (clauses 5-8). The 27001:2022
 *    foreword states the text is aligned with ISO/IEC 27002:2022, and Annex A
 *    lists the same controls. The Annex A table itself was not read (paywalled).
 */

export type Framework = "SOC2-TSC-2017" | "ISO27001-2022-AnnexA";

export interface ControlRef {
  framework: Framework;
  id: string;
  title: string;
  /** keys into CONTROL_SOURCES */
  sources: string[];
}

export interface ControlSource {
  key: string;
  /** shown in the HTML (no URL there: the pack is self-contained) */
  title: string;
  url: string;
  /** what exactly this source verified */
  verified: string;
}

export const CONTROL_SOURCES: Record<string, ControlSource> = {
  "aicpa-tsc-canonical": {
    key: "aicpa-tsc-canonical",
    title: "AICPA, 2017 Trust Services Criteria (With Revised Points of Focus, 2022), TSP section 100",
    url: "https://www.aicpa-cima.com/resources/download/2017-trust-services-criteria-with-revised-points-of-focus-2022",
    verified: "Canonical publication page (download needs a free AICPA account; the text itself was read from the SEC copy below).",
  },
  "aicpa-sec-letter": {
    key: "aicpa-sec-letter",
    title: "AICPA comment letter to the SEC, file S7-09-22 (6 May 2022), reproducing TSP section 100",
    url: "https://www.sec.gov/comments/s7-09-22/s70922-20128331-291060.pdf",
    verified: "Criterion ids and full criterion text for CC4.1, CC7.1, CC8.1 (read word for word).",
  },
  "iso27002-2022-preview": {
    key: "iso27002-2022-preview",
    title: "ISO/IEC 27002:2022 (third edition), official preview: table of contents",
    url: "https://www.vde-verlag.de/iec-normen/preview-pdf/info_isoiec27002%7Bed3.0%7Den.pdf",
    verified: "Control ids and titles 8.8, 8.15, 8.29, 8.32.",
  },
  "iso27001-2022-preview": {
    key: "iso27001-2022-preview",
    title: "ISO/IEC 27001:2022 (third edition), official preview: foreword and contents",
    url: "https://www.vde-verlag.de/iec-normen/preview-pdf/info_isoiec27001%7Bed3.0%7Den.pdf",
    verified: "Annex A (normative) 'Information security controls reference' exists; the foreword says the text is aligned with ISO/IEC 27002:2022.",
  },
};

const SOC = ["aicpa-sec-letter", "aicpa-tsc-canonical"];
const ISO = ["iso27002-2022-preview", "iso27001-2022-preview"];

export type ControlKey = "CC4.1" | "CC7.1" | "CC8.1" | "A.8.8" | "A.8.15" | "A.8.29" | "A.8.32";

export const CONTROLS: Record<ControlKey, ControlRef> = {
  "CC4.1": {
    framework: "SOC2-TSC-2017" as Framework, id: "CC4.1", sources: SOC,
    title: "COSO Principle 16: The entity selects, develops, and performs ongoing and/or separate evaluations to ascertain whether the components of internal control are present and functioning.",
  },
  "CC7.1": {
    framework: "SOC2-TSC-2017" as Framework, id: "CC7.1", sources: SOC,
    title: "To meet its objectives, the entity uses detection and monitoring procedures to identify (1) changes to configurations that result in the introduction of new vulnerabilities, and (2) susceptibilities to newly discovered vulnerabilities.",
  },
  "CC8.1": {
    framework: "SOC2-TSC-2017" as Framework, id: "CC8.1", sources: SOC,
    title: "The entity authorizes, designs, develops or acquires, configures, documents, tests, approves, and implements changes to infrastructure, data, software, and procedures to meet its objectives.",
  },
  "A.8.8": { framework: "ISO27001-2022-AnnexA" as Framework, id: "8.8", sources: ISO, title: "Management of technical vulnerabilities" },
  "A.8.15": { framework: "ISO27001-2022-AnnexA" as Framework, id: "8.15", sources: ISO, title: "Logging" },
  "A.8.29": { framework: "ISO27001-2022-AnnexA" as Framework, id: "8.29", sources: ISO, title: "Security testing in development and acceptance" },
  "A.8.32": { framework: "ISO27001-2022-AnnexA" as Framework, id: "8.32", sources: ISO, title: "Change management" },
};

/** The pack's sections and the controls each is evidence relevant to. */
export type PackSection = "assessments" | "findings" | "remediation" | "ledger" | "coverage";

export const SECTION_CONTROLS: Record<PackSection, ControlKey[]> = {
  // runs on every change and on new public techniques: ongoing evaluations,
  // detection of new vulnerabilities, security testing.
  assessments: ["CC4.1", "CC7.1", "A.8.8", "A.8.29"],
  // confirmed (exploit-proven) weaknesses: vulnerability identification.
  findings: ["CC7.1", "A.8.8"],
  // fix + re-verify of the same exploit: changes tested before closing.
  remediation: ["CC8.1", "A.8.8", "A.8.29", "A.8.32"],
  // signed, hash-chained record of every engine action.
  ledger: ["CC4.1", "A.8.15"],
  // what was NOT tested: limits of the evaluation, stated up front.
  coverage: ["CC4.1", "A.8.8"],
};

export const SECTION_WHY: Record<PackSection, string> = {
  assessments: "Assessment runs in the window, by state: a record of ongoing, change-driven security testing.",
  findings: "Weaknesses proven by an executed exploit, each with its sha256 proof digest.",
  remediation: "For each proven weakness: whether the fix was re-tested with the same exploit, and when.",
  ledger: "The append-only, hash-chained, Ed25519-signed log of the engine's actions, verified against the org public key.",
  coverage: "What was NOT tested or not proven in the window, so the evidence is not read as wider than it is.",
};

export function controlsFor(section: PackSection): ControlRef[] {
  return SECTION_CONTROLS[section].map((k) => CONTROLS[k]);
}

export const DISCLAIMER =
  "This pack is evidence for an auditor's review. It is not an audit opinion, an attestation or a certification of any kind, " +
  "and it does not state that any control is in place or operating. Control references show where the evidence may be relevant.";
