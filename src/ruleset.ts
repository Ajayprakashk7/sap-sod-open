import type { AuthCondition, Ruleset, SodFunction, SodRisk } from "./types.js";

const c = (object: string, field: string, values: string[]): AuthCondition => ({ object, field, values });
const act = (object: string, values: string[]) => c(object, "ACTVT", values);
const CREATE_CHANGE = ["01", "02"];
const f = (id: string, name: string, process: string, transactions: string[], conditions: AuthCondition[], orgField?: string): SodFunction =>
  ({ id, name, process, transactions, conditions, orgField });

export const STARTER_FUNCTIONS: SodFunction[] = [
  // ---- Procure to Pay ----
  f("VENDOR_MASTER", "Maintain vendor master", "P2P", ["XK01", "XK02", "MK01", "MK02", "BP"],
    [act("F_LFA1_GEN", CREATE_CHANGE), c("F_LFA1_BUK", "BUKRS", ["*"]), act("F_LFA1_BUK", CREATE_CHANGE)], "BUKRS"),
  f("PAYMENT_RUN", "Execute payment run", "P2P", ["F110"],
    [c("F_REGU_BUK", "BUKRS", ["*"]), act("F_REGU_BUK", ["01", "02"])], "BUKRS"),
  f("VENDOR_PAYMENT", "Post vendor payment", "P2P", ["F-53", "F-58"],
    [c("F_BKPF_BUK", "BUKRS", ["*"]), act("F_BKPF_BUK", ["01"])], "BUKRS"),
  f("PO_CREATE", "Create purchase order", "P2P", ["ME21N", "ME22N"],
    [act("M_BEST_BSA", ["01", "02"]), c("M_BEST_EKO", "EKORG", ["*"])], "EKORG"),
  f("PO_RELEASE", "Release purchase order", "P2P", ["ME29N", "ME28"],
    [c("M_BEST_FRG", "FRGGR", ["*"]), c("M_BEST_FRG", "FRGSX", ["*"])], "FRGGR"),
  f("GOODS_RECEIPT", "Post goods receipt", "P2P", ["MIGO", "MB01"],
    [act("M_MSEG_BWA", ["01"]), c("M_MSEG_BWA", "BWART", ["101", "103", "105"]), c("M_MSEG_WER", "WERKS", ["*"])], "WERKS"),
  f("INVOICE_VERIFY", "Enter/verify vendor invoice", "P2P", ["MIRO", "MIR7"],
    [c("M_RECH_BUK", "BUKRS", ["*"]), act("M_RECH_BUK", ["01"])], "BUKRS"),
  f("PR_CREATE", "Create purchase requisition", "P2P", ["ME51N", "ME52N"],
    [act("M_BANF_BSA", ["01", "02"]), c("M_BANF_EKO", "EKORG", ["*"])], "EKORG"),
  f("INVENTORY_COUNT", "Enter inventory count", "P2P", ["MI04", "MI01"],
    [c("I_ISEG_WER", "WERKS", ["*"]), act("I_ISEG_WER", ["01", "02"])], "WERKS"),
  // ---- Order to Cash ----
  f("CUSTOMER_MASTER", "Maintain customer master", "O2C", ["XD01", "XD02", "FD02", "BP"],
    [act("F_KNA1_GEN", CREATE_CHANGE), c("F_KNA1_BUK", "BUKRS", ["*"]), act("F_KNA1_BUK", CREATE_CHANGE)], "BUKRS"),
  f("BILLING", "Create billing document", "O2C", ["VF01", "VF04"],
    [c("V_VBAK_VKO", "VKORG", ["*"]), act("V_VBAK_VKO", ["01"])], "VKORG"),
  f("PRICING", "Maintain pricing conditions", "O2C", ["VK11", "VK12"],
    [c("V_KONH_VKO", "VKORG", ["*"]), act("V_KONH_VKO", CREATE_CHANGE)], "VKORG"),
  f("CREDIT_RELEASE", "Release credit-blocked orders", "O2C", ["VKM3", "VKM4", "FD32"],
    [act("F_KNKA_MAN", ["02", "01"]), c("F_KNKA_KKB", "KKBER", ["*"])], "KKBER"),
  f("SALES_ORDER", "Create sales order", "O2C", ["VA01", "VA02"],
    [c("V_VBAK_VKO", "VKORG", ["*"]), act("V_VBAK_VKO", CREATE_CHANGE), c("V_VBAK_AAT", "AUART", ["*"])], "VKORG"),
  f("DELIVERY", "Create outbound delivery", "O2C", ["VL01N", "VL02N"],
    [c("V_LIKP_VST", "VSTEL", ["*"]), act("V_LIKP_VST", ["01", "02"])], "VSTEL"),
  f("INCOMING_PAYMENT", "Post incoming payment", "O2C", ["F-28", "F-26"],
    [c("F_BKPF_BUK", "BUKRS", ["*"]), act("F_BKPF_BUK", ["01"])], "BUKRS"),
  // ---- Finance ----
  f("JOURNAL_POST", "Post journal entry", "FI", ["FB50", "FB01", "F-02"],
    [c("F_BKPF_BUK", "BUKRS", ["*"]), act("F_BKPF_BUK", ["01"])], "BUKRS"),
  f("JOURNAL_APPROVE", "Release parked journal documents", "FI", ["FBV0", "FBV2"],
    [c("F_BKPF_BUK", "BUKRS", ["*"]), act("F_BKPF_BUK", ["43", "02"])], "BUKRS"),
  f("BANK_MASTER", "Maintain house bank / bank master", "FI", ["FI12", "FI13"],
    [act("F_BNKA_MAN", CREATE_CHANGE), c("F_BNKA_BUK", "BUKRS", ["*"])], "BUKRS"),
  f("GL_MASTER", "Maintain G/L account master", "FI", ["FS00", "FSP0"],
    [act("F_SKA1_BUK", CREATE_CHANGE), c("F_SKA1_BUK", "BUKRS", ["*"])], "BUKRS"),
  f("AP_INVOICE", "Post AP invoice", "FI", ["FB60", "FB65"],
    [c("F_BKPF_BUK", "BUKRS", ["*"]), act("F_BKPF_BUK", ["01"]), c("F_BKPF_KOA", "KOART", ["K"])], "BUKRS"),
  f("PERIOD_CLOSE", "Open/close posting periods", "FI", ["OB52", "S_ALR_87003642"],
    [act("F_BKPF_BUP", ["02"]), c("F_BKPF_BUK", "BUKRS", ["*"])], "BUKRS"),
  f("ASSET_MASTER", "Maintain asset master", "FI", ["AS01", "AS02"],
    [act("A_A_ANLKL", CREATE_CHANGE), c("A_A_ANLKL", "ANLKL", ["*"])], "ANLKL"),
  f("ASSET_POST", "Post asset transactions", "FI", ["ABUMN", "ABZON", "F-90"],
    [act("A_B_ANLKL", ["01"]), c("A_B_ANLKL", "ANLKL", ["*"])], "ANLKL"),
  // ---- BASIS / IT ----
  f("USER_ADMIN", "Administer users", "BASIS", ["SU01", "SU10"],
    [act("S_USER_GRP", CREATE_CHANGE), c("S_USER_GRP", "CLASS", ["*"])], "CLASS"),
  f("ROLE_ADMIN", "Administer roles/profiles", "BASIS", ["PFCG"],
    [act("S_USER_AGR", CREATE_CHANGE), c("S_USER_AGR", "ACT_GROUP", ["*"])], "ACT_GROUP"),
  f("TRANSPORT_RELEASE", "Release transport requests", "BASIS", ["SE10", "SE09"],
    [c("S_TRANSPRT", "TTYPE", ["*"]), act("S_TRANSPRT", ["43"])], "TTYPE"),
  f("TRANSPORT_IMPORT", "Import transports (STMS)", "BASIS", ["STMS"],
    [act("S_CTS_ADMI", ["IMPA", "IMPS", "TADM"])], undefined),
  f("CLIENT_OPEN", "Open client / system change settings", "BASIS", ["SCC4", "SE06"],
    [c("S_ADMI_FCD", "S_ADMI_FCD", ["NADM", "UADM", "*"])], undefined),
  f("DEBUG_CHANGE", "Debug with change / ABAP development", "BASIS", ["SE38", "SE80", "SA38"],
    [act("S_DEVELOP", ["01", "02"]), c("S_DEVELOP", "OBJTYPE", ["DEBUG", "PROG", "*"])], "OBJTYPE"),
  f("TABLE_MAINTAIN", "Maintain table data directly", "BASIS", ["SM30", "SM31", "SE16N"],
    [act("S_TABU_DIS", ["02"]), c("S_TABU_DIS", "DICBERCLS", ["*"])], "DICBERCLS"),
  f("RFC_ADMIN", "Administer RFC destinations", "BASIS", ["SM59"],
    [act("S_RFC_ADM", CREATE_CHANGE), c("S_RFC_ADM", "RFCDEST", ["*"])], "RFCDEST"),
  f("RFC_EXECUTE", "Execute RFC function modules", "BASIS", ["SE37", "SM59"],
    [c("S_RFC", "RFC_TYPE", ["FUGR", "FUNC", "*"]), c("S_RFC", "RFC_NAME", ["*"])], "RFC_NAME"),
  f("JOB_ADMIN", "Administer background jobs of others", "BASIS", ["SM36", "SM37"],
    [c("S_BTCH_ADM", "BTCADMIN", ["Y", "*"])], undefined),
  // ---- HR / Payroll ----
  f("HR_MASTER", "Maintain HR master data", "HR", ["PA30", "PA40"],
    [c("P_ORGIN", "INFTY", ["0008", "0001", "*"]), c("P_ORGIN", "AUTHC", ["W", "E", "*"])], "INFTY"),
  f("PAYROLL_RUN", "Run payroll", "HR", ["PC00_M99_CALC", "PC00_M10_CALC"],
    [act("P_PYEVRUN", ["01"]), c("P_PYEVRUN", "ABKRS", ["*"])], "ABKRS"),
  f("PAYROLL_BANK", "Create payroll bank transfer", "HR", ["PC00_M99_CIPE", "PC00_M99_FPAYM"],
    [act("P_PCR", ["01"]), c("P_PCR", "ABKRS", ["*"])], "ABKRS"),
  f("TIME_DATA", "Maintain time data", "HR", ["PA61", "CAT2"],
    [c("P_ORGIN", "INFTY", ["2001", "2002", "*"]), c("P_ORGIN", "AUTHC", ["W", "E", "*"])], "INFTY"),
  f("ORG_MANAGE", "Maintain organisational structure", "HR", ["PP01", "PPOME"],
    [c("PLOG", "OTYPE", ["O", "S", "*"]), act("PLOG", CREATE_CHANGE)], "OTYPE"),
];

const r = (id: string, name: string, process: string, severity: SodRisk["severity"], a: string, b: string, description: string, remediation: string): SodRisk =>
  ({ id, name, process, severity, functionA: a, functionB: b, description, remediation });

export const STARTER_RISKS: SodRisk[] = [
  r("SOD-P2P-01", "Vendor master + payment run", "P2P", "critical", "VENDOR_MASTER", "PAYMENT_RUN",
    "Can create/change a vendor (incl. bank details) and pay it — classic fictitious-vendor fraud path.",
    "Split vendor-master maintenance from F110 execution; if unavoidable, restrict one function to a different company code and add independent payment-proposal review."),
  r("SOD-P2P-02", "Purchase order + goods receipt", "P2P", "high", "PO_CREATE", "GOODS_RECEIPT",
    "Can order goods and confirm their receipt, defeating three-way match control.",
    "Separate PO creation (ME21N) from MIGO posting, or restrict goods receipt to plants the buyer cannot order for."),
  r("SOD-P2P-03", "Invoice verification + payment run", "P2P", "critical", "INVOICE_VERIFY", "PAYMENT_RUN",
    "Can book a vendor invoice and release its payment without a second person.",
    "Remove F110 from AP invoice roles; payment run belongs to treasury/AP lead with proposal review."),
  r("SOD-P2P-04", "PO create + PO release", "P2P", "high", "PO_CREATE", "PO_RELEASE",
    "Can create and release own purchase orders, bypassing approval limits.",
    "Release strategy codes (M_BEST_FRG) must sit with approvers who cannot create POs."),
  r("SOD-P2P-05", "Vendor master + vendor payment posting", "P2P", "critical", "VENDOR_MASTER", "VENDOR_PAYMENT",
    "Can change vendor bank details and post a manual payment to that vendor.",
    "Manual payments (F-53/F-58) and vendor master must be different people; review bank-detail changes (CDHDR) weekly."),
  r("SOD-P2P-06", "Purchase requisition + purchase order", "P2P", "medium", "PR_CREATE", "PO_CREATE",
    "Can raise a requisition and convert it to a PO without independent demand check.",
    "Keep requisitioner and buyer roles separate for the same purchasing organisation."),
  r("SOD-P2P-07", "Inventory count + goods receipt", "P2P", "high", "INVENTORY_COUNT", "GOODS_RECEIPT",
    "Can move stock and adjust the count that would reveal the shortage.",
    "Counting teams must not post goods movements in the counted plant during the count window."),
  r("SOD-O2C-01", "Customer master + billing", "O2C", "high", "CUSTOMER_MASTER", "BILLING",
    "Can create a customer and bill it, enabling fictitious-revenue or diversion schemes.",
    "Customer master (credit-relevant fields) belongs outside order/billing operations."),
  r("SOD-O2C-02", "Pricing + credit release", "O2C", "high", "PRICING", "CREDIT_RELEASE",
    "Can cut prices and release the credit block that should stop the order.",
    "Pricing maintenance and credit management must be separate; log condition changes."),
  r("SOD-O2C-03", "Sales order + billing", "O2C", "medium", "SALES_ORDER", "BILLING",
    "Can create an order and bill it without delivery/credit checkpoints in between.",
    "Split order entry from VF01 billing for the same sales organisation."),
  r("SOD-O2C-04", "Customer master + incoming payment", "O2C", "high", "CUSTOMER_MASTER", "INCOMING_PAYMENT",
    "Can alter customer data and post/clear incoming payments (lapping risk).",
    "Cash application (F-28) must not maintain customer master data."),
  r("SOD-O2C-05", "Delivery + billing", "O2C", "medium", "DELIVERY", "BILLING",
    "Can ship goods and create the invoice, hiding quantity/price manipulation.",
    "Separate warehouse delivery confirmation from billing creation."),
  r("SOD-FI-01", "Journal post + journal approve", "FI", "critical", "JOURNAL_POST", "JOURNAL_APPROVE",
    "Can post and release own journal entries, defeating four-eyes in the GL.",
    "Parked-document release (FBV0) must exclude users who can post in the same company code."),
  r("SOD-FI-02", "Bank master + payment run", "FI", "critical", "BANK_MASTER", "PAYMENT_RUN",
    "Can change house-bank details and run payments — direct cash diversion path.",
    "FI12 bank maintenance is treasury-master data; never combine with F110."),
  r("SOD-FI-03", "G/L master + journal post", "FI", "high", "GL_MASTER", "JOURNAL_POST",
    "Can create G/L accounts and post to them, hiding entries in unaudited accounts.",
    "Chart-of-accounts maintenance separate from daily posting roles."),
  r("SOD-FI-04", "AP invoice + payment run", "FI", "critical", "AP_INVOICE", "PAYMENT_RUN",
    "Can post an AP invoice and pay it in the same hands.",
    "As SOD-P2P-03: F110 execution must be independent of invoice entry."),
  r("SOD-FI-05", "Period open/close + journal post", "FI", "high", "PERIOD_CLOSE", "JOURNAL_POST",
    "Can reopen closed periods and back-post journals into them.",
    "OB52 belongs to closing lead; alert on period reopening."),
  r("SOD-FI-06", "Asset master + asset posting", "FI", "medium", "ASSET_MASTER", "ASSET_POST",
    "Can create assets and post acquisitions/transfers to them.",
    "Split asset master maintenance from asset transaction posting."),
  r("SOD-IT-01", "User admin + role admin", "BASIS", "critical", "USER_ADMIN", "ROLE_ADMIN",
    "Can create a user and grant it any role — full self-service privilege escalation.",
    "SU01 and PFCG must be different administrators; review both change documents."),
  r("SOD-IT-02", "Transport release + PRD import", "BASIS", "critical", "TRANSPORT_RELEASE", "TRANSPORT_IMPORT",
    "Can release own changes and import them into production without review.",
    "Developers release in DEV; BASIS imports in PRD; the same person must not do both for PRD."),
  r("SOD-IT-03", "Client open + table maintenance", "BASIS", "critical", "CLIENT_OPEN", "TABLE_MAINTAIN",
    "Can open the client and change data/settings directly, bypassing change recording.",
    "SCC4/SE06 restricted to BASIS lead with change-window approval; alert on client opening."),
  r("SOD-IT-04", "Debug/change + direct table maintenance", "BASIS", "critical", "DEBUG_CHANGE", "TABLE_MAINTAIN",
    "Can alter program behaviour at runtime and edit production data directly.",
    "S_DEVELOP change/debug must not exist in PRD dialog users; use emergency access with logging."),
  r("SOD-IT-05", "RFC destination admin + RFC execution", "BASIS", "high", "RFC_ADMIN", "RFC_EXECUTE",
    "Can point RFC destinations at arbitrary systems and execute function modules through them.",
    "SM59 administration separate from broad S_RFC execution; restrict RFC_NAME patterns."),
  r("SOD-IT-06", "Background job admin + payment run", "BASIS", "high", "JOB_ADMIN", "PAYMENT_RUN",
    "Can schedule/modify other users' jobs, including payment jobs, outside F110 controls.",
    "S_BTCH_ADM=Y is an admin function; payment users must not hold it."),
  r("SOD-IT-07", "Role admin + transport import", "BASIS", "high", "ROLE_ADMIN", "TRANSPORT_IMPORT",
    "Can build roles and import them into PRD, granting access without approval.",
    "Role build (DEV/QAS) and PRD import must be separated like any other change."),
  r("SOD-HR-01", "HR master (pay data) + payroll run", "HR", "critical", "HR_MASTER", "PAYROLL_RUN",
    "Can change salary/bank infotypes and run payroll — ghost-employee / pay diversion path.",
    "PA30 pay-relevant infotypes and payroll execution must be different people."),
  r("SOD-HR-02", "Payroll run + bank transfer creation", "HR", "critical", "PAYROLL_RUN", "PAYROLL_BANK",
    "Can run payroll and create the bank file that pays it, without independent release.",
    "Bank transfer (CIPE/FPAYM) release belongs to finance/treasury, not payroll operators."),
  r("SOD-HR-03", "Time data + payroll run", "HR", "high", "TIME_DATA", "PAYROLL_RUN",
    "Can enter overtime/absence data and run the payroll that pays it.",
    "Time administration separate from payroll execution for the same payroll area."),
  r("SOD-HR-04", "Org management + HR master", "HR", "medium", "ORG_MANAGE", "HR_MASTER",
    "Can create positions/org units and assign people/pay to them.",
    "Org design (PP01) separate from employee master maintenance."),
  r("SOD-X-01", "Vendor master + customer master", "FI", "medium", "VENDOR_MASTER", "CUSTOMER_MASTER",
    "Maintains both sides of business-partner master data; weakens counterparty controls.",
    "Split AP and AR master-data ownership where team size allows."),
  r("SOD-X-02", "Journal post + payment run", "FI", "high", "JOURNAL_POST", "PAYMENT_RUN",
    "Can post journals and execute payments, covering payment manipulation in the GL.",
    "GL posting roles should not execute F110."),
];

export const STARTER_RULESET: Ruleset = {
  name: "sap-sod-open starter ruleset",
  version: "1.0.0",
  note: "Starter ruleset for small SAP teams and auditors without SAP GRC. It is NOT GRC-equivalent: validate every function against your release/customising (SU24 proposals, ACTVT values) before audit use, and extend it with your own risks.",
  functions: STARTER_FUNCTIONS,
  risks: STARTER_RISKS,
};

export function validateRuleset(rs: Ruleset): string[] {
  const errors: string[] = [];
  const fnIds = new Set<string>();
  for (const fn of rs.functions) {
    if (fnIds.has(fn.id)) errors.push(`duplicate function ${fn.id}`);
    fnIds.add(fn.id);
    if (!fn.transactions.length) errors.push(`function ${fn.id} has no transactions`);
    if (!fn.conditions.length) errors.push(`function ${fn.id} has no authorization conditions (T-code-only functions are not allowed)`);
  }
  const riskIds = new Set<string>();
  for (const risk of rs.risks) {
    if (riskIds.has(risk.id)) errors.push(`duplicate risk ${risk.id}`);
    riskIds.add(risk.id);
    if (!fnIds.has(risk.functionA)) errors.push(`risk ${risk.id} references unknown function ${risk.functionA}`);
    if (!fnIds.has(risk.functionB)) errors.push(`risk ${risk.id} references unknown function ${risk.functionB}`);
    if (risk.functionA === risk.functionB) errors.push(`risk ${risk.id} conflicts a function with itself`);
  }
  return errors;
}
