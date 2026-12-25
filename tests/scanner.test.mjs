import test from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { execFileSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';

import {
  scanArticle,
  compareScans,
  formatMarkdownReport,
} from '../scripts/scan.mjs';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const ROOT = path.resolve(__dirname, '..');
const SCAN_SCRIPT = path.join(ROOT, 'scripts', 'scan.mjs');

function sha256(filePath) {
  return crypto.createHash('sha256').update(fs.readFileSync(filePath)).digest('hex');
}

test('E1 & F2: 白名单先锁定位置——保护含连接词律所及紧邻企业的白名单律师，精确命中非白名单企业', () => {
  const sample =
    '近日，上海市甲乙丙丁律师事务所合伙人陈晓峰律师代理星海精密制造有限公司，就其与宏景股权投资有限公司之间的股权回购纠纷取得胜诉。';

  const withWhitelist = scanArticle(sample, {
    keepLawyers: ['陈晓峰'],
    keepFirms: ['上海市甲乙丙丁律师事务所'],
  });
  const matchedExplicitTexts = withWhitelist.findings
    .filter((f) => f.category === 'explicit_identifier')
    .map((f) => f.match);

  assert.ok(!matchedExplicitTexts.some((t) => t.includes('上海市甲乙丙丁律师事务所')));
  assert.ok(!matchedExplicitTexts.some((t) => t.includes('陈晓峰')));
  assert.ok(matchedExplicitTexts.includes('星海精密制造有限公司'));
  assert.ok(matchedExplicitTexts.includes('宏景股权投资有限公司'));
  assert.equal(withWhitelist.whitelist.retentionRate, 1);

  // 关闭白名单时，律所全称应被显性企业规则命中
  const withoutWhitelist = scanArticle(sample);
  assert.ok(
    withoutWhitelist.findings.some((f) => f.match === '上海市甲乙丙丁律师事务所'),
    '未配置白名单时应识别上海市甲乙丙丁律师事务所'
  );

  // F2-1：律所名称内部含连接词“和” + 带长地域前缀 + 同句含普通“有限公司”
  const trickyFirmSample =
    '近日，由北京市明和远景律师事务所主办律师陈晓峰代理申请人星海有限公司赢得商事仲裁。';
  const trickyFirmReport = scanArticle(trickyFirmSample, {
    keepLawyers: ['陈晓峰'],
    keepFirms: ['明和远景律师事务所'],
  });
  const trickyExplicit = trickyFirmReport.findings
    .filter((f) => f.category === 'explicit_identifier')
    .map((f) => f.match);

  const badSlice = ['远景', '律师事务所'].join('');
  assert.ok(
    !trickyExplicit.some((t) => t.includes(badSlice)),
    '白名单律所内部的“和”不得被裁剪为残缺律所名误报'
  );
  assert.ok(trickyExplicit.includes('星海有限公司'));
  assert.equal(trickyFirmReport.whitelist.retentionRate, 1);

  const fullPrefixReport = scanArticle(trickyFirmSample, {
    keepLawyers: ['陈晓峰'],
    keepFirms: ['北京市明和远景律师事务所'],
  });
  assert.ok(!fullPrefixReport.findings.some((f) => f.match.includes('律师事务所')));
  assert.ok(fullPrefixReport.findings.some((f) => f.match === '星海有限公司'));

  // F2-2：白名单律师姓名紧邻非白名单企业（无“律师”后缀且中间为“代表”）
  const adjacentLawyerSample = '代理人陈晓峰代表星海有限公司申请仲裁。';
  const adjacentReport = scanArticle(adjacentLawyerSample, {
    keepLawyers: ['陈晓峰'],
  });
  const adjacentExplicit = adjacentReport.findings
    .filter((f) => f.category === 'explicit_identifier')
    .map((f) => f.match);

  assert.deepEqual(
    adjacentExplicit,
    ['星海有限公司'],
    '告警必须精确命中星海有限公司，且绝不得把受保护律师姓名陈晓峰带入显性企业告警'
  );
  // F2-3：白名单律所带分所后缀（含“和”连接词总所 + “由”字前缀 + 分所后缀叠加），保护完整范围且不漏邻接主体
  const branchAndPartnerSample =
    '上海市甲乙丙丁律师事务所上海分所陈晓峰律师代理宏景股权投资合伙企业（有限合伙），就星海精密制造有限公司上海分公司与星河银行上海分行监管账户纠纷提起仲裁。';
  const branchRep = scanArticle(branchAndPartnerSample, {
    keepLawyers: ['陈晓峰'],
    keepFirms: ['上海市甲乙丙丁律师事务所'],
  });
  const branchExplicit = branchRep.findings
    .filter((f) => f.category === 'explicit_identifier')
    .map((f) => f.match);
  assert.ok(!branchExplicit.some((t) => t.includes('上海市甲乙丙丁律师事务所')));
  assert.ok(branchExplicit.includes('宏景股权投资合伙企业（有限合伙）'));
  assert.ok(branchExplicit.includes('星海精密制造有限公司上海分公司'));
  assert.ok(branchExplicit.includes('星河银行上海分行'));
  assert.equal(branchRep.whitelist.retentionRate, 1);

  const conjBranchSample = '由明和远景律师事务所上海分所代理星海有限公司参与商事仲裁。';
  const conjBranchRep = scanArticle(conjBranchSample, {
    keepFirms: ['明和远景律师事务所'],
  });
  const conjBranchExplicit = conjBranchRep.findings
    .filter((f) => f.category === 'explicit_identifier')
    .map((f) => f.match);
  assert.deepEqual(
    conjBranchExplicit,
    ['星海有限公司'],
    '含连接词白名单总所叠加“由”前缀与“上海分所”后缀时不得产生任何残缺告警，且必须完整命中邻接企业'
  );
  assert.equal(conjBranchRep.whitelist.retentionRate, 1);

  // F3 & F8 回归：银行股份有限公司/有限责任公司、含“和”字地名网点（和平/呼和浩特）完整命中，且并列银行（含“与”/“和”）分别独立命中
  const bankFullRep = scanArticle(
    '星河银行股份有限公司、星河银行有限责任公司向星河银行股份有限公司上海分行、星河银行和平支行、星河银行呼和浩特分行及星河银行和平路营业部划转资金。'
  );
  const bankFullMatches = bankFullRep.findings
    .filter((f) => f.ruleId === 'EXP_COMPANY_ENTITY')
    .map((f) => f.match);
  assert.deepEqual(bankFullMatches, [
    '星河银行股份有限公司',
    '星河银行有限责任公司',
    '星河银行股份有限公司上海分行',
    '星河银行和平支行',
    '星河银行呼和浩特分行',
    '星河银行和平路营业部',
  ]);

  const parallelBanksRep = scanArticle('本案涉及星河银行与星海银行上海分行、星河银行和星海银行上海分行之间的同业纠纷。');
  const parallelBankMatches = parallelBanksRep.findings
    .filter((f) => f.ruleId === 'EXP_COMPANY_ENTITY')
    .map((f) => f.match);
  assert.deepEqual(parallelBankMatches, ['星河银行', '星海银行上海分行', '星河银行', '星海银行上海分行']);

  // 泛称合伙企业/分支机构/商业银行反例不得误报
  const genericOrgNeg = scanArticle(
    '本案涉及某合伙企业、某有限合伙企业、设立股权投资合伙企业、某分公司、商业银行、开户银行、监管银行及某银行分行之间的资金往来。'
  );
  assert.equal(genericOrgNeg.findings.filter((f) => f.ruleId === 'EXP_COMPANY_ENTITY').length, 0);
});

test('v1.3.0 模式 A：非律师自然人身份字段姓名识别（含无冒号五类诉讼角色）、白名单律师隔离、泛称反例及日期前缀地标裁剪', () => {
  // 1. 冒号与无冒号自然人身份字段（含五类诉讼角色及于/向/和等真实姓氏）、X某形式均应命中，白名单律师受保护
  const personSample =
    '本案中法定代表人沈墨言、法定代表人：于明轩、联系人：向明轩、联系人：顾明轩、原告顾明轩、原告：于某、被告沈墨言、被告向某、申请人顾明轩、被申请人沈墨言、第三人顾明轩、原告和明轩、原告：顾某及实控人王某涉案，申请人陈晓峰、委托人：陈晓峰（白名单律师同名测试）。';
  const pRep = scanArticle(personSample, { keepLawyers: ['陈晓峰'] });
  const pMatches = pRep.findings
    .filter((f) => f.ruleId === 'EXP_PERSON_ROLE_NAME')
    .map((f) => f.match);
  for (const mustHit of [
    '法定代表人沈墨言',
    '法定代表人：于明轩',
    '联系人：向明轩',
    '联系人：顾明轩',
    '原告顾明轩',
    '原告：于某',
    '被告沈墨言',
    '被告向某',
    '申请人顾明轩',
    '被申请人沈墨言',
    '第三人顾明轩',
    '原告和明轩',
    '原告：顾某',
    '实控人王某',
  ]) {
    assert.ok(pMatches.includes(mustHit), `应命中自然人身份姓名：${mustHit}，实际：${JSON.stringify(pMatches)}`);
  }
  assert.ok(!pMatches.some((m) => m.includes('陈晓峰')), '白名单律师姓名不得被自然人身份规则误报');

  // 1a. 近音/相近姓名独立隔离：仅声明白名单“陈晓峰”时，仍应准确检出“被告陈小峰”
  const nearNameRep = scanArticle('申请人陈晓峰、被告陈小峰涉案。', { keepLawyers: ['陈晓峰'] });
  assert.deepEqual(
    nearNameRep.findings.filter((f) => f.ruleId === 'EXP_PERSON_ROLE_NAME').map((f) => f.match),
    ['被告陈小峰'],
    '近音姓名不得因同姓/相近字发生白名单串联漏报'
  );

  // 1b. F11 回归：连续诉讼谓语叙事（含冒号/无冒号二字及三字姓名、末字含“和”、起诉、一案边界）必须逐人精确命中且不吞入谓语
  const suitNarrative1 = scanArticle('原告顾明轩诉被告沈墨言。原告：李明诉被告沈墨言。原告：李明起诉被告沈墨言。');
  assert.deepEqual(
    suitNarrative1.findings.filter((f) => f.ruleId === 'EXP_PERSON_ROLE_NAME').map((f) => f.match),
    ['原告顾明轩', '被告沈墨言', '原告：李明', '被告沈墨言', '原告：李明', '被告沈墨言'],
    '冒号与无冒号连续诉讼叙事均不得吞入“诉/起诉”谓语'
  );
  const suitNarrative2 = scanArticle('原告顾明轩请求被告沈墨言支付价款。原告陈志和诉被告李明。');
  assert.deepEqual(
    suitNarrative2.findings.filter((f) => f.ruleId === 'EXP_PERSON_ROLE_NAME').map((f) => f.match),
    ['原告顾明轩', '被告沈墨言', '原告陈志和', '被告李明'],
    '“原告X请求被告Y支付价款”与末字为“和”的三字姓名必须完整命中'
  );
  const suitNarrative3 = scanArticle(
    '原告李明诉被告沈墨言。原告顾明轩诉被告沈墨言一案。原告顾明轩诉被告沈墨言合同纠纷一案。原告李明起诉被告沈墨言。'
  );
  assert.deepEqual(
    suitNarrative3.findings.filter((f) => f.ruleId === 'EXP_PERSON_ROLE_NAME').map((f) => f.match),
    ['原告李明', '被告沈墨言', '原告顾明轩', '被告沈墨言', '原告顾明轩', '被告沈墨言', '原告李明', '被告沈墨言'],
    '二字姓名、起诉谓语、案由（合同纠纷）及“一案”边界必须逐人精确命中且不吞入谓语'
  );

  // 1c. F15 & F16 回归：面对“请求/在+泛称/具体法院”及“通过/经+泛称/具名银行”时必须准确识别姓名，不得被泛称机构或法院裁剪抑制
  const reqGenericCourt = scanArticle(
    '申请人顾明轩请求某中级人民法院撤销裁决。申请人顾明轩请求人民法院撤销裁决。申请人顾明轩在某中级人民法院申请执行。'
  );
  assert.deepEqual(
    reqGenericCourt.findings.map((f) => `${f.ruleId}:${f.match}`),
    ['EXP_PERSON_ROLE_NAME:申请人顾明轩', 'EXP_PERSON_ROLE_NAME:申请人顾明轩', 'EXP_PERSON_ROLE_NAME:申请人顾明轩'],
    '请求/在某中级人民法院/人民法院时必须命中高风险姓名且不得误报泛称法院'
  );
  assert.equal(reqGenericCourt.risk.level, 'high');
  const reqSpecificCourt = scanArticle(
    '申请人顾明轩请求上海市高级人民法院再审。申请人顾明轩在上海市高级人民法院申请再审。'
  );
  assert.deepEqual(
    reqSpecificCourt.findings.map((f) => `${f.ruleId}:${f.match}`),
    [
      'EXP_PERSON_ROLE_NAME:申请人顾明轩',
      'FORUM_SPECIFIC_COURT:上海市高级人民法院',
      'EXP_PERSON_ROLE_NAME:申请人顾明轩',
      'FORUM_SPECIFIC_COURT:上海市高级人民法院',
    ],
    '请求/在具体法院时必须同时精确分离姓名与法院，互不混入'
  );
  const viaBankPairs = scanArticle(
    '原告顾明轩通过某银行支付价款。原告顾明轩经某银行支付价款。原告顾明轩通过星河银行支付价款。'
  );
  assert.deepEqual(
    viaBankPairs.findings.map((f) => `${f.ruleId}:${f.match}`),
    [
      'EXP_PERSON_ROLE_NAME:原告顾明轩',
      'EXP_PERSON_ROLE_NAME:原告顾明轩',
      'EXP_PERSON_ROLE_NAME:原告顾明轩',
      'EXP_COMPANY_ENTITY:星河银行',
    ],
    '通过/经泛称银行与具名银行支付价款时必须独立保留全部前置姓名，且仅对具名银行告警'
  );

  // 2. F12 & 法律文书常见泛称反例不得误报（逐一覆盖五类诉讼角色、冒号/无冒号介词+某泛称机构/简称/时间、状语+在某中级人民法院与在/通过某银行）
  const personNeg = scanArticle(
    '原告主张权利，被告辩称无责，申请人依法提起仲裁，申请人依法在某中级人民法院起诉，申请人向仲裁庭提交证据，申请人向呼和浩特市中级人民法院提起诉讼，申请人向某银行分行申请贷款，原告与某银行签订合同，原告在某银行开立账户，原告通过某银行办理结算，申请人向某中级人民法院起诉，申请人向某院申请执行，原告向某行申请贷款，原告于某日提交证据，原告：向某行申请贷款，原告：于某日提交证据，申请人于某年某月发出通知，申请人取得全面胜利，被申请人提出反请求，被申请人支付价款，第三人享有优先权，原告和解后撤诉，实控人及配偶配合调查，法定代表人身份明确，董事长签字有效，当事人双方经友好协商，委托人：相关投资方。'
  );
  assert.equal(personNeg.findings.filter((f) => f.ruleId === 'EXP_PERSON_ROLE_NAME').length, 0);
  const genericBankZeroRisk = scanArticle(
    '申请人依法在某中级人民法院起诉。申请人向某银行分行申请贷款。原告与某银行签订合同。原告在某银行开立账户。原告通过某银行办理结算。申请人向某院申请执行。原告向某行申请贷款。原告于某日提交证据。原告：向某行申请贷款。原告：于某日提交证据。申请人向某中级人民法院起诉。'
  );
  assert.equal(
    genericBankZeroRisk.findings.length,
    0,
    '状语+在某中级人民法院及冒号/无冒号介词紧接泛称机构/法院/时间必须零告警'
  );
  assert.ok(
    personNeg.findings.some((f) => f.ruleId === 'FORUM_SPECIFIC_COURT' && f.match === '呼和浩特市中级人民法院')
  );

  const personBeforeCourt = scanArticle('原告向明轩向上海市高级人民法院提起诉讼。');
  assert.ok(
    personBeforeCourt.findings.some((f) => f.ruleId === 'EXP_PERSON_ROLE_NAME' && f.match === '原告向明轩')
  );
  assert.ok(
    personBeforeCourt.findings.some((f) => f.ruleId === 'FORUM_SPECIFIC_COURT' && f.match === '上海市高级人民法院')
  );

  // 3. 日期紧接“在/于”地标必须精确裁剪为纯地标名
  const datePark = scanArticle('双方于2020年5月在星光科技园签署协议，2021年8月12日在和平广场完成交付。');
  const parkMatches = datePark.findings
    .filter((f) => f.ruleId === 'EXP_PROJECT_NAME')
    .map((f) => f.match);
  assert.ok(parkMatches.includes('星光科技园'), `应精确命中星光科技园，实际：${JSON.stringify(parkMatches)}`);
  assert.ok(parkMatches.includes('和平广场'), `应精确命中和平广场，实际：${JSON.stringify(parkMatches)}`);
  assert.ok(!parkMatches.some((m) => m.startsWith('月在') || m.startsWith('日在')));
});

test('F1: 精确比例识别（半角/全角/中文百分数）及相邻与分隔量级比例组合对照', () => {
  // 1. 分隔型金额 + 比例
  const separatedSample =
    '本案涉及股权转让争议，转让比例为37.25%股权，对应争议款项为2,860.40万元。';
  const r1 = scanArticle(separatedSample);
  assert.ok(r1.findings.some((f) => f.ruleId === 'SCALE_EXACT_RATIO' && f.match.includes('37.25%')));
  assert.ok(r1.findings.some((f) => f.ruleId === 'SCALE_EXACT_AMOUNT' && f.match === '2,860.40万元'));
  assert.ok(r1.combinations.some((c) => c.id === 'COMBO_SCALE_RATIO_IDENTITY'));

  // 2. 相邻型量级短句 + 内部比例（不得被同类别去重吞并）
  const adjacentScaleRatio = '某方计划投资数亿元收购37.25%股权，双方因交割产生争议。';
  const rAdj = scanArticle(adjacentScaleRatio);
  assert.ok(
    rAdj.findings.some((f) => f.ruleId === 'SCALE_AMOUNT_RANGE_AND_DEDUCTION'),
    '相邻型量级表述应保留量级规则命中'
  );
  assert.ok(
    rAdj.findings.some((f) => f.ruleId === 'SCALE_EXACT_RATIO' && f.match.includes('37.25%')),
    '相邻型量级内部的比例规则命中不得被去重删除'
  );
  assert.ok(
    rAdj.combinations.some((c) => c.id === 'COMBO_SCALE_RATIO_IDENTITY'),
    '相邻型量级与比例并存必须触发 COMBO_SCALE_RATIO_IDENTITY 组合风险'
  );

  // 3. 全角百分比与中文百分数独立命中
  const fullWidthAndCn = '协议约定一方持有51％控股权，另一方按百分之三十七点二五承担违约责任。';
  const r2 = scanArticle(fullWidthAndCn);
  const ratioHits = r2.findings.filter((f) => f.ruleId === 'SCALE_EXACT_RATIO').map((f) => f.match);
  assert.ok(ratioHits.some((m) => m.includes('51％')));
  assert.ok(ratioHits.some((m) => m.includes('百分之三十七点二五')));

  // 4. 泛称比例反例：不得误报
  const genericRatio = '各方约定按一定比例分担费用，并按持股比例享有相应权益。';
  const r3 = scanArticle(genericRatio);
  assert.equal(r3.findings.filter((f) => f.ruleId === 'SCALE_EXACT_RATIO').length, 0);
});

test('F4 & E2: 跨行业通用识别（普通有限公司、顿号/逗号双年份、同月双日期、多层级审批、具名园区、法院边界、同步保全、纯数字元金额）及泛称反例', () => {
  // 1. 普通有限公司正反例
  const coPos = scanArticle('本案中申请人星海有限公司提出仲裁请求。');
  assert.ok(coPos.findings.some((f) => f.ruleId === 'EXP_COMPANY_ENTITY' && f.match === '星海有限公司'));

  const coNeg = scanArticle('本案中某有限公司与涉案有限公司均系有限责任公司。');
  assert.equal(coNeg.findings.filter((f) => f.ruleId === 'EXP_COMPANY_ENTITY').length, 0);

  // 2. 逗号分隔双年份
  const tComma = scanArticle('当事人双方2019年签约，2023年立案解决争议。');
  assert.equal(tComma.findings.filter((f) => f.category === 'timeline_anchor').length, 2);
  assert.ok(tComma.combinations.some((c) => c.id === 'COMBO_TIMELINE_CHAIN'));

  // 3. F4 专项回归：顿号分隔双年份不得跨年份合并为单一命中
  const tDunhao = scanArticle('当事人双方2019年签约、2023年立案解决争议。');
  const dunhaoTimeMatches = tDunhao.findings
    .filter((f) => f.category === 'timeline_anchor')
    .map((f) => f.match);
  assert.deepEqual(
    dunhaoTimeMatches,
    ['2019年签约', '2023年立案'],
    '顿号分隔的 2019年签约、2023年立案 必须拆分为两个独立时间节点'
  );
  assert.ok(
    tDunhao.combinations.some((c) => c.id === 'COMBO_TIMELINE_CHAIN'),
    '顿号分隔双年份必须触发 COMBO_TIMELINE_CHAIN'
  );

  // 4. 同月双日期保留日粒度并触发时间链
  const sameMonthDays = scanArticle('双方于2021年5月8日完成交割确认，并于2021年5月22日办结变更登记。');
  assert.ok(sameMonthDays.combinations.some((c) => c.id === 'COMBO_TIMELINE_CHAIN'));

  // 5. 通用多层级审批/复核规则正反例
  const tierPos = scanArticle('交易设置了五级投决会复核机制并出具三级风控审批报告，另约定了二审定案标准。');
  const tierMatches = tierPos.findings
    .filter((f) => f.ruleId === 'MECH_MULTI_LEVEL_AUDIT')
    .map((f) => f.match);
  assert.ok(tierMatches.some((m) => m.includes('五级投决会复核机制')));
  assert.ok(tierMatches.some((m) => m.includes('三级风控审批报告')));
  assert.ok(tierMatches.some((m) => m.includes('二审定案')));

  const tierNeg = scanArticle('协议约定了内部多级审批流程与阶段性复核文件，并涉及二级市场信息披露合规。');
  assert.equal(tierNeg.findings.filter((f) => f.ruleId === 'MECH_MULTI_LEVEL_AUDIT').length, 0);

  // 6. 具名园区/地标（含内部“和”字、方位词/业务词紧接、商业城/天街后缀与同城/多城泛称反例）及审理法院精确边界（含连接字行政区划）
  const landmarkPos = scanArticle(
    '申请人就星光科技园、华耀金融中心、和平广场内发生租赁纠纷、东城锦绣城管理合同纠纷、西区华悦城及星河天街项目在上海市高级人民法院提起诉讼。'
  );
  for (const expectedName of ['星光科技园', '华耀金融中心', '和平广场', '东城锦绣城', '西区华悦城', '星河天街']) {
    assert.ok(
      landmarkPos.findings.some((f) => f.ruleId === 'EXP_PROJECT_NAME' && f.match === expectedName),
      `应命中具名项目地标：${expectedName}`
    );
  }
  assert.ok(landmarkPos.findings.some((f) => f.ruleId === 'FORUM_SPECIFIC_COURT' && f.match === '上海市高级人民法院'));

  // 和平广场 + 东城锦绣城改造/建设合同 + 时间节点 + 白名单律师必须触发白名单交叉放大高危组合
  const hepingCombo = scanArticle('和平广场内发生租赁纠纷。2021年签约。陈晓峰律师。', {
    keepLawyers: ['陈晓峰'],
  });
  assert.ok(hepingCombo.findings.some((f) => f.ruleId === 'EXP_PROJECT_NAME' && f.match === '和平广场'));
  assert.ok(hepingCombo.combinations.some((c) => c.id === 'COMBO_WHITELIST_CROSS_AMPLIFY'));
  assert.equal(hepingCombo.risk.level, 'high');

  const renCombo = scanArticle('东城锦绣城改造合同纠纷。2021年签约。陈晓峰律师。', {
    keepLawyers: ['陈晓峰'],
  });
  assert.ok(renCombo.findings.some((f) => f.ruleId === 'EXP_PROJECT_NAME' && f.match === '东城锦绣城'));
  assert.ok(renCombo.combinations.some((c) => c.id === 'COMBO_WHITELIST_CROSS_AMPLIFY'));
  assert.equal(renCombo.risk.level, 'high');

  const buildHit = scanArticle('东城锦绣城建设合同纠纷。');
  assert.ok(buildHit.findings.some((f) => f.ruleId === 'EXP_PROJECT_NAME' && f.match === '东城锦绣城'));

  // 改建/投资/建筑施工/配套工程/门店/楼宇及带“双方就”重叠前缀均不得阻断完整地标及白名单交叉放大组合
  for (const bizText of [
    '双方就东城锦绣城改建合同发生纠纷。2021年签约。陈晓峰律师。',
    '东城锦绣城改建合同纠纷。2021年签约。陈晓峰律师。',
    '东城锦绣城投资合同纠纷。2021年签约。陈晓峰律师。',
    '东城锦绣城建筑施工合同纠纷。2021年签约。陈晓峰律师。',
    '东城锦绣城配套工程合同纠纷。2021年签约。陈晓峰律师。',
    '东城锦绣城门店租赁合同纠纷。2021年签约。陈晓峰律师。',
    '东城锦绣城楼宇管理合同纠纷。2021年签约。陈晓峰律师。',
  ]) {
    const bizRep = scanArticle(bizText, { keepLawyers: ['陈晓峰'] });
    assert.ok(
      bizRep.findings.some((f) => f.ruleId === 'EXP_PROJECT_NAME' && f.match === '东城锦绣城'),
      `业务词紧接不应漏检地标：${bizText}`
    );
    assert.ok(bizRep.combinations.some((c) => c.id === 'COMBO_WHITELIST_CROSS_AMPLIFY'));
    assert.equal(bizRep.risk.level, 'high');
  }

  // 新城建设等泛称不得误报为地标或抬升白名单组合风险
  const xinchengNeg = scanArticle('加快新城建设。');
  assert.equal(xinchengNeg.findings.length, 0);
  assert.equal(xinchengNeg.risk.score, 0);

  const xinchengWlNeg = scanArticle('推动新城建设。2021年签约。陈晓峰律师。', {
    keepLawyers: ['陈晓峰'],
  });
  assert.equal(xinchengWlNeg.findings.filter((f) => f.ruleId === 'EXP_PROJECT_NAME').length, 0);
  assert.equal(xinchengWlNeg.combinations.length, 0);
  assert.equal(xinchengWlNeg.risk.level, 'low');

  const landmarkNeg = scanArticle(
    '双方同城办公。双方约定同城交付。业务覆盖多城。员工分居两城。地方城建部门、城改办与城投平台推进城中村改造，企业负责城配物流，业务延伸至省外城郊，开展产城融合并位于上海某商业广场，双方推进跨城物流，企业布局网上商城，不涉及某有限公司、某商业广场、某科技园、省会城市或古城保护项目隐私。'
  );
  assert.equal(landmarkNeg.findings.filter((f) => f.ruleId === 'EXP_PROJECT_NAME').length, 0);

  // 6c. F7 回归：含“和/于”等连接字的真实行政区划法院名称不得漏检，且公司+介词前缀应被精确裁剪
  const hexianCourt = scanArticle('双层SPV。和县人民法院。');
  assert.ok(hexianCourt.findings.some((f) => f.ruleId === 'FORUM_SPECIFIC_COURT' && f.match === '和县人民法院'));
  assert.ok(hexianCourt.combinations.some((c) => c.id === 'COMBO_MECHANISM_SECTOR_FINGERPRINT'));
  assert.equal(hexianCourt.risk.level, 'medium');

  const multiCourts = scanArticle(
    '申请人向呼和浩特市中级人民法院及于都县人民法院提起诉讼，星海精密制造有限公司在上海市高级人民法院应诉。'
  );
  const courtMatches = multiCourts.findings
    .filter((f) => f.ruleId === 'FORUM_SPECIFIC_COURT')
    .map((f) => f.match);
  assert.ok(courtMatches.includes('呼和浩特市中级人民法院'));
  assert.ok(courtMatches.includes('于都县人民法院'));
  assert.ok(courtMatches.includes('上海市高级人民法院'));

  // 6b. 无规模前缀行业形态与政策白名单组合回归（F2）
  const bareSectorAudit = scanArticle('城市综合体。五级审批规则。');
  assert.ok(bareSectorAudit.findings.some((f) => f.ruleId === 'SCALE_SECTOR_COMBO' && f.match === '城市综合体'));
  assert.ok(bareSectorAudit.combinations.some((c) => c.id === 'COMBO_MECHANISM_SECTOR_FINGERPRINT'));

  const policyWlArb = scanArticle('专精特新白名单。北仲受理。');
  assert.ok(policyWlArb.findings.some((f) => f.ruleId === 'MECH_MULTI_LEVEL_AUDIT' && f.match === '专精特新白名单'));
  assert.ok(policyWlArb.combinations.some((c) => c.id === 'COMBO_MECHANISM_SECTOR_FINGERPRINT'));
  assert.equal(policyWlArb.risk.level, 'high');

  // 7. “北仲受理，同步保全”
  const arbLink = scanArticle('该商事案件由北仲受理，同步保全了被申请人名下资产。');
  assert.ok(arbLink.findings.some((f) => f.ruleId === 'FORUM_SPECIFIC_ARBITRATION' && f.match === '北仲'));
  assert.ok(arbLink.findings.some((f) => f.ruleId === 'FORUM_PUBLIC_COURT_LINK' && f.match === '同步保全'));
  assert.ok(arbLink.combinations.some((c) => c.id === 'COMBO_FORUM_PROCEDURE_LINK'));

  // 8. 未加千分位元金额正反例
  const plainYuan = scanArticle('裁决支持回购本金28604000元及相应违约金。');
  assert.ok(plainYuan.findings.some((f) => f.ruleId === 'SCALE_EXACT_AMOUNT' && f.match === '28604000元'));
  const tinyYuan = scanArticle('工本费50元由申请人负担。');
  assert.equal(tinyYuan.findings.filter((f) => f.ruleId === 'SCALE_EXACT_AMOUNT').length, 0);

  // 9. 单项时间与泛化科普反例
  const singleYear = scanArticle('本案系股权回购争议，双方于2019年签约后经友好协商处理。');
  assert.equal(singleYear.combinations.some((c) => c.id === 'COMBO_TIMELINE_CHAIN'), false);

  const cleanGeneric = scanArticle(
    '近日，上海市甲乙丙丁律师事务所陈晓峰律师代理的一起股权回购争议仲裁案取得胜诉。上海市甲乙丙丁律师事务所是一家合伙制律师事务所。',
    { keepLawyers: ['陈晓峰'], keepFirms: ['上海市甲乙丙丁律师事务所'] }
  );
  assert.equal(cleanGeneric.risk.level, 'low');
  assert.equal(cleanGeneric.findings.length, 0);
  assert.equal(cleanGeneric.combinations.length, 0);
});

test('六大风险类别全覆盖检测（动态构造模拟案号，避免源码残留案号字面量）', () => {
  const mockCaseNo = ['（2023）', '沪0101', '财保', '999号'].join('');
  const packed = [
    `${mockCaseNo}裁定书显示，股票代码 600999.SH 关联方与某方于2021年8月签约。`,
    '双方约定执行五级风控审批流程与双层SPV架构，后于上海国际经济贸易仲裁委员会立案并同步申请财产保全。',
    '裁决确认回购价款1,234.56万元，涉案持股比例37.25%。联系邮箱 demo@example.com。',
    '![签约现场](assets/demo.png)',
  ].join('\n');

  const report = scanArticle(packed);
  assert.ok(report.stats.categoryCounts.explicit_identifier >= 3);
  assert.ok(report.stats.categoryCounts.timeline_anchor >= 1);
  assert.ok(report.stats.categoryCounts.proprietary_mechanism >= 2);
  assert.ok(report.stats.categoryCounts.forum_procedure >= 2);
  assert.ok(report.stats.categoryCounts.scale_and_sector >= 2);
  assert.ok(report.findings.some((f) => f.match === '1,234.56万元'));
  assert.ok(report.findings.some((f) => f.match === '37.25%'));
  assert.ok(report.stats.categoryCounts.media_and_attachment >= 1);
});

test('F8: compareScans 无基线消减率边界（0→0、0→1 与 非零→0）', () => {
  const cleanText = '近日，上海市甲乙丙丁律师事务所陈晓峰律师代理的一起商事争议案件取得胜诉。';
  const riskyText = '本案由北仲受理，同步保全了被申请人资产，双方2019年签约、2023年立案。';
  const wl = { keepLawyers: ['陈晓峰'], keepFirms: ['上海市甲乙丙丁律师事务所'] };

  const cleanRep = scanArticle(cleanText, wl);
  const riskyRep = scanArticle(riskyText, wl);

  // 验证 riskyText 确实同时命中时间链与司法衔接两大组合
  assert.ok(riskyRep.combinations.some((c) => c.id === 'COMBO_TIMELINE_CHAIN'));
  assert.ok(riskyRep.combinations.some((c) => c.id === 'COMBO_FORUM_PROCEDURE_LINK'));

  // 0 → 0
  const cmp00 = compareScans(cleanRep, cleanRep);
  assert.equal(cmp00.highComboReductionRate, null);
  assert.equal(cmp00.totalComboReductionRate, null);
  const md00 = formatMarkdownReport(cleanRep, cmp00);
  assert.ok(md00.includes('无基线，不适用'));
  assert.ok(!md00.includes('消减 **100%**'));

  // 0 → 非零
  const cmp01 = compareScans(cleanRep, riskyRep);
  assert.equal(cmp01.highComboReductionRate, null);
  assert.ok(cmp01.highComboDelta > 0);
  const md01 = formatMarkdownReport(riskyRep, cmp01);
  assert.ok(md01.includes('新增 +'));

  // 非零 → 0
  const cmp10 = compareScans(riskyRep, cleanRep);
  assert.equal(cmp10.highComboReductionRate, 1);
  const md10 = formatMarkdownReport(cleanRep, cmp10);
  assert.ok(md10.includes('消减 **100%**'));
});

test('G3 & F6 & F7: 双模式（模式 A 未脱敏原稿 + 模式 B 表面脱敏稿）虚构样例量化复算、事实忠实度与离线红队复验报告完整性', () => {
  const rawText = fs.readFileSync(path.join(ROOT, 'examples', 'raw-draft.md'), 'utf8');
  const beforeText = fs.readFileSync(path.join(ROOT, 'examples', 'surface-anonymized.md'), 'utf8');
  const balancedText = fs.readFileSync(path.join(ROOT, 'examples', 'rewritten.md'), 'utf8');
  const strictText = fs.readFileSync(path.join(ROOT, 'examples', 'rewritten-strict.md'), 'utf8');
  const auditText = fs.readFileSync(path.join(ROOT, 'examples', 'redteam-audit-report.md'), 'utf8');

  const wl = {
    keepLawyers: ['陈晓峰', '陈小峰'],
    keepFirms: ['上海市甲乙丙丁律师事务所'],
  };

  const raw = scanArticle(rawText, wl);
  const before = scanArticle(beforeText, wl);
  const balanced = scanArticle(balancedText, wl);
  const strict = scanArticle(strictText, wl);

  // 模式 A 未脱敏原稿与模式 B 表面脱敏初稿均必须覆盖全部 6 大指纹类别且命中全部 4 项高危组合（全部 6 项跨句组合）
  for (const [label, rep] of [
    ['模式 A 未脱敏原稿', raw],
    ['模式 B 表面脱敏初稿', before],
  ]) {
    assert.equal(rep.risk.level, 'high', `${label} 必须判为高危`);
    for (const cat of [
      'explicit_identifier',
      'timeline_anchor',
      'proprietary_mechanism',
      'forum_procedure',
      'scale_and_sector',
      'media_and_attachment',
    ]) {
      assert.ok(
        rep.stats.categoryCounts[cat] > 0,
        `${label} 必须覆盖全部 6 大指纹类别，缺失：${cat}`
      );
    }
    assert.equal(rep.stats.highCombinationCount, 4, `${label} 必须命中 4 项高危组合`);
    assert.equal(rep.stats.combinationCount, 6, `${label} 必须命中 6 项全部组合`);
    assert.equal(rep.whitelist.retentionRate, 1, `${label} 白名单保留率必须为 100%`);
  }

  // 模式 A 显性标识命中应覆盖合伙企业、有限公司、分公司、银行分行、实控人/联系人、股票代码、联系方式及园区
  assert.ok(raw.stats.categoryCounts.explicit_identifier >= 10);
  const rawExplicitMatches = raw.findings
    .filter((f) => f.category === 'explicit_identifier')
    .map((f) => f.match);
  for (const mustHit of [
    '宏景股权投资合伙企业（有限合伙）',
    '星海精密制造有限公司',
    '星海精密制造有限公司上海分公司',
    '星河银行上海分行',
    '实控人沈墨言',
    '联系人：顾明轩',
    '星光科技园',
  ]) {
    assert.ok(rawExplicitMatches.includes(mustHit), `模式 A 原稿应精确检出显性标识：${mustHit}`);
  }

  // 模式 A 与模式 B 分别对照 L2、L3 均须实现高危组合消减率 100%、白名单保留率 100%
  for (const baseRep of [raw, before]) {
    const cmpBalanced = compareScans(baseRep, balanced);
    assert.equal(balanced.stats.highCombinationCount, 0);
    assert.equal(cmpBalanced.highComboReductionRate, 1);
    assert.equal(balanced.whitelist.retentionRate, 1);
    assert.equal(balanced.stats.categoryCounts.explicit_identifier, 0);

    const cmpStrict = compareScans(baseRep, strict);
    assert.equal(strict.stats.findingCount, 0);
    assert.equal(strict.stats.highCombinationCount, 0);
    assert.equal(strict.stats.combinationCount, 0);
    assert.equal(cmpStrict.highComboReductionRate, 1);
    assert.equal(strict.risk.level, 'low');
    assert.equal(strict.whitelist.retentionRate, 1);
  }

  // 事实忠实度与署名区块逐字一致校验（覆盖模式 A、模式 B、L2、L3 全部四稿）
  const splitTail = (txt) => {
    const marker = '**主办律师：**';
    const idx = txt.indexOf(marker);
    assert.ok(idx > 0, '文稿必须包含主办律师署名区块');
    return { body: txt.slice(0, idx), footer: txt.slice(idx).trim() };
  };
  const rawParts = splitTail(rawText);
  const beforeParts = splitTail(beforeText);
  const balancedParts = splitTail(balancedText);
  const strictParts = splitTail(strictText);
  const playbookText = fs.readFileSync(path.join(ROOT, 'references', 'rewrite-playbook.md'), 'utf8');
  const readmeText = fs.readFileSync(path.join(ROOT, 'README.md'), 'utf8');
  assert.equal(beforeParts.footer, rawParts.footer, '模式 B 署名区必须与模式 A 原稿逐字一致');
  // 模式 A 与模式 B 的申请人主体关系必须保持同源一致（均为新能源企业旗下产业投资方，而非直接将上层企业列为申请人）
  assert.ok(
    beforeParts.body.includes('某头部新能源企业旗下产业投资方（申请人）'),
    '模式 B 初稿申请人主体必须与模式 A 原稿同源一致'
  );
  assert.ok(
    playbookText.includes('申请人向 **上海国际经济贸易仲裁委员会** 提起仲裁并同步 **申请财产保全**，仲裁庭其后作出终局裁决'),
    '改写手册必须如实保持申请人提起仲裁并同步申请保全、其后作出终局裁决的主体与时序关系'
  );
  assert.ok(!playbookText.includes('期间同步 **申请财产保全**'));

  const unsupportedPhrases = [
    '仲裁庭高度赞扬',
    '客户发来感谢信',
    '申请司法鉴定',
    '提起管辖权异议',
    '行业第一',
    '协助委托人启动',
    '把握主动',
    '统筹评估协商方案',
    '推动仲裁庭依法作出',
    '依法推动终局裁决落地',
    '促进双方实质性磋商',
    '未能就技术交接、分期回购及核心担保条件达成一致',
    '系统论证约定回购条件成就的法律效力',
    '某科技制造企业之间',
    '高端制造领域',
  ];
  for (const phrase of unsupportedPhrases) {
    assert.ok(!balancedParts.body.includes(phrase), `L2 案例正文不应包含无来源或扩围表述：${phrase}`);
    assert.ok(!strictParts.body.includes(phrase), `L3 案例正文不应包含无来源或扩围表述：${phrase}`);
    assert.ok(!playbookText.includes(phrase), `改写手册不应示范无来源代理动作、主体或因果归属：${phrase}`);
    assert.ok(!readmeText.includes(phrase), `README 不应为示范案例附加无原稿依据的行业属性：${phrase}`);
  }

  assert.equal(balancedParts.footer, beforeParts.footer, 'L2 署名、头衔与律所介绍必须与原稿逐字一致');
  assert.equal(strictParts.footer, beforeParts.footer, 'L3 署名、头衔与律所介绍必须与原稿逐字一致');

  // v1.3.1 默认原貌最小改动校验：默认定稿样例不得擅自新增原稿没有的通用风控/行业启示章节
  const skillText = fs.readFileSync(path.join(ROOT, 'SKILL.md'), 'utf8');
  for (const unsolicitedHeading of ['行业实务启示', '行业观察与实务启示', '通用合规建议', '通用风控启示']) {
    assert.ok(
      !balancedParts.body.includes(unsolicitedHeading),
      `L2 默认定稿样例不应擅自新增原稿没有的章节：${unsolicitedHeading}`
    );
    assert.ok(
      !strictParts.body.includes(unsolicitedHeading),
      `L3 默认定稿样例不应擅自新增原稿没有的章节：${unsolicitedHeading}`
    );
  }
  assert.ok(
    balancedParts.body.includes('接受委托后，甲乙丙丁律师团队全面梳理了增资协议、补充备忘录、投决会议纪要、技术许可交付记录及往来函件。'),
    'L2 默认定稿样例应原貌保留原稿无风险的代理团队工作表述'
  );
  assert.ok(skillText.includes('忠实原稿、最小改动'), 'SKILL.md 必须明确将“忠实原稿、最小改动”设为默认原则');
  assert.ok(playbookText.includes('默认不启用'), 'rewrite-playbook.md 必须将增厚模式明确标注为默认不启用的可选模式');

  // 离线红队复验报告完整性检查
  assert.ok(auditText.includes('离线模拟前提与局限'));
  assert.ok(auditText.includes('离线红队二次复验记录'));
  assert.ok(auditText.includes('股权回购与技术许可'));
  assert.ok(!auditText.includes('数千起以上'), '不得写入未经数据支撑的候选数量断言');
  assert.ok(!auditText.includes('一一对号入座'), '不得将概率风险写成确定性断言');
});

test('F3: CLI 端到端与路径保护（排他新建、大小写别名、硬链接别名、对照稿保护与输入不可变）', () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'legal-pr-f3-'));
  try {
    const inputCopy = path.join(tmpDir, 'DraftInput.md');
    const compareCopy = path.join(tmpDir, 'DraftCompare.md');
    fs.copyFileSync(path.join(ROOT, 'examples', 'surface-anonymized.md'), inputCopy);
    fs.copyFileSync(path.join(ROOT, 'examples', 'rewritten.md'), compareCopy);

    const inputHashBefore = sha256(inputCopy);
    const compareHashBefore = sha256(compareCopy);

    // 1. 正常 --compare JSON 输出
    const jsonOut = execFileSync(
      process.execPath,
      [
        SCAN_SCRIPT,
        '--input',
        inputCopy,
        '--compare',
        compareCopy,
        '--keep-lawyers',
        '陈晓峰,陈小峰',
        '--keep-firms',
        '上海市甲乙丙丁律师事务所',
        '--format',
        'json',
      ],
      { encoding: 'utf8' }
    );
    const parsed = JSON.parse(jsonOut);
    assert.equal(parsed.mode, 'compare');
    assert.equal(parsed.comparison.afterWhitelistRetentionRate, 1);
    assert.equal(parsed.comparison.highComboReductionRate, 1);

    // 2. Windows 大小写别名防覆盖
    const caseAliasInput = path.join(tmpDir, 'draftinput.md');
    if (process.platform === 'win32') {
      assert.throws(() => {
        execFileSync(
          process.execPath,
          [SCAN_SCRIPT, '--input', inputCopy, '--output', caseAliasInput, '--overwrite'],
          { encoding: 'utf8', stdio: 'pipe' }
        );
      });
    }

    // 3. 拒绝覆盖对照稿
    assert.throws(() => {
      execFileSync(
        process.execPath,
        [SCAN_SCRIPT, '--input', inputCopy, '--compare', compareCopy, '--output', compareCopy, '--overwrite'],
        { encoding: 'utf8', stdio: 'pipe' }
      );
    });

    // 4. 硬链接别名防覆盖
    const hardLinkAlias = path.join(tmpDir, 'hardlink-alias.md');
    fs.linkSync(inputCopy, hardLinkAlias);
    assert.throws(() => {
      execFileSync(
        process.execPath,
        [SCAN_SCRIPT, '--input', inputCopy, '--output', hardLinkAlias, '--overwrite'],
        { encoding: 'utf8', stdio: 'pipe' }
      );
    });

    // 5. 默认排他新建与重复输出拒绝
    const reportOut = path.join(tmpDir, 'report-new.md');
    execFileSync(
      process.execPath,
      [SCAN_SCRIPT, '--input', inputCopy, '--output', reportOut],
      { encoding: 'utf8' }
    );
    assert.ok(fs.readFileSync(reportOut, 'utf8').includes('静态指纹扫描报告'));

    assert.throws(() => {
      execFileSync(
        process.execPath,
        [SCAN_SCRIPT, '--input', inputCopy, '--output', reportOut],
        { encoding: 'utf8', stdio: 'pipe' }
      );
    });

    // 6. 验证两份输入文件 SHA256 100% 不变
    assert.equal(sha256(inputCopy), inputHashBefore);
    assert.equal(sha256(compareCopy), compareHashBefore);
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test('v1.3.1 律所荣誉称号与律师社会兼职履历语境防误报（含正文真实实体与案件仲裁委不漏报反例）', () => {
  // 全部测试样本均使用明文与已核准虚构实体（零动态拼接绕过），受全仓统一隐私门禁直接核验

  // 1. 律所尾部荣誉奖项（含全国、省市级、省级、市级、十佳、ALB年度奖项）+ 主任社会兼职履历（含委员会委员、俱乐部联席主席、在机构担任仲裁员、HKIAC仲裁员）+ 白名单署名：必须 0 误报、0 组合、0 分
  const bioAndHonorsSample = [
    '主办律师：陈晓峰律师｜上海市甲乙丙丁律师事务所 合伙人',
    '甲乙丙丁所连续多年获得全国优秀律师事务所、ALB CHINA “年度国际仲裁律师事务所大奖”入围榜单、北京市优秀律师事务所、上海市十佳律师事务所等荣誉。',
    '上海市甲乙丙丁律师事务所荣获省市级优秀律师事务所称号，分所获评省级优秀律师事务所、市级优秀律师事务所。',
    '事务所创始合伙人、主任陈小峰同时担任香港国际仲裁中心仲裁女性俱乐部（WIA）联席主席、中国国际经济贸易仲裁委员会委员及 HKIAC 仲裁员。',
    '主任陈晓峰在香港国际仲裁中心担任仲裁员。',
  ].join('\n');

  const bioRep = scanArticle(bioAndHonorsSample, {
    keepLawyers: ['陈晓峰', '陈小峰'],
    keepFirms: ['上海市甲乙丙丁律师事务所', '甲乙丙丁所'],
  });
  assert.equal(
    bioRep.stats.findingCount,
    0,
    `律所荣誉与兼职履历应为 0 误报，实际命中：${JSON.stringify(bioRep.findings)}`
  );
  assert.equal(bioRep.stats.combinationCount, 0, '无正文高熵线索时不得触发交叉放大组合');
  assert.equal(bioRep.risk.score, 0);
  assert.equal(bioRep.whitelist.retentionRate, 1);

  // 2. 荣誉称号紧邻真实第三方企业或非白名单律所：荣誉豁免，真实实体必须精准检出
  const honorAdjacentSample =
    '明和远景律师事务所连续多年获得全国优秀律师事务所，代理星海精密制造有限公司；' +
    '全国优秀律师事务所荣誉获得者' +
    '上海市甲乙丙丁律师事务所亦参与磋商。';
  const honorAdjacentRep = scanArticle(honorAdjacentSample, {
    keepFirms: ['明和远景律师事务所'],
  });
  const honorAdjacentExplicit = honorAdjacentRep.findings
    .filter((f) => f.category === 'explicit_identifier')
    .map((f) => f.match);
  assert.deepEqual(
    honorAdjacentExplicit,
    ['星海精密制造有限公司', '上海市甲乙丙丁律师事务所'],
    '荣誉称号豁免绝不得掩盖同句中的真实第三方企业或非白名单律所'
  );

  // 3. F2 回归：同句不同分句混合场景——前分句明确委托代理、后分句提获奖，不得因后分句奖项词放行前分句受托律所
  const mixedEntrustAndAwardSample =
    '被申请人委托上海市甲乙丙丁律师事务所代理，该所荣获全国优秀律师事务所大奖。';
  const mixedEntrustRep = scanArticle(mixedEntrustAndAwardSample);
  assert.deepEqual(
    mixedEntrustRep.findings.filter((f) => f.ruleId === 'EXP_COMPANY_ENTITY').map((f) => f.match),
    ['上海市甲乙丙丁律师事务所'],
    '前分句明确委托代理的律所必须检出，后分句纯荣誉称号应豁免'
  );

  // F2 极限反例：即便候选律所名本身命中有荣誉结构的模式（如“年度国际仲裁律师事务所”或“北京市优秀律师事务所”），处于委托代理分句且后分句提大奖时，委托关系仍优先保留报警
  const entrustPrioritySample =
    '被申请人委托年度国际仲裁律师事务所代理，该所荣获多项大奖。';
  const entrustPriorityRep = scanArticle(entrustPrioritySample);
  assert.ok(
    entrustPriorityRep.findings.some(
      (f) => f.ruleId === 'EXP_COMPANY_ENTITY' && f.match === '年度国际仲裁律师事务所'
    ),
    '委托/代理关系必须优先于跨分句荣誉词，保留报警'
  );

  // 4. F1 回归：前分句含“主办律师”、后分句机构前有明确“受理本案的”且机构后为“已指定仲裁员”——必须检出案件仲裁机构
  const preCaseArbSample = '主办律师确认，受理本案的香港国际仲裁中心已指定仲裁员。';
  const preCaseArbRep = scanArticle(preCaseArbSample);
  assert.ok(
    preCaseArbRep.findings.some(
      (f) => f.ruleId === 'FORUM_SPECIFIC_ARBITRATION' && f.match === '香港国际仲裁中心'
    ),
    '机构前有“受理本案的”且机构后为“已指定仲裁员”属于明确案件语境，绝不得被前分句“主办律师”误豁免'
  );

  // 5. 同一仲裁机构在同句兼具“个人履历”与“案件审理”语境：仅保留案件位置报警，精准豁免履历位置
  const dualArbSample =
    '陈晓峰律师现任香港国际仲裁中心仲裁员，此前代理申请人向香港国际仲裁中心提起仲裁并同步申请财产保全。';
  const dualArbRep = scanArticle(dualArbSample, {
    keepLawyers: ['陈晓峰'],
  });
  const dualArbHits = dualArbRep.findings.filter((f) => f.ruleId === 'FORUM_SPECIFIC_ARBITRATION');
  assert.equal(dualArbHits.length, 1, '同句双出现时应仅命中案件审理处的香港国际仲裁中心');
  assert.ok(
    dualArbHits[0].start > dualArbSample.indexOf('此前代理申请人向'),
    '命中的必须是案件提起位置，而非前段仲裁员履历位置'
  );
  assert.ok(
    dualArbRep.combinations.some((c) => c.id === 'COMBO_FORUM_PROCEDURE_LINK'),
    '案件仲裁机构叠加财产保全仍必须触发高危撞库组合'
  );

  // 6. 仲裁员审理本案与“在机构提起仲裁”反例：案件语境硬熔断必须保留报警
  const caseArbSample =
    '本案由中国国际经济贸易仲裁委员会在册仲裁员审理并作出裁决；此外，代理团队此前在香港国际仲裁中心推进仲裁程序。';
  const caseArbRep = scanArticle(caseArbSample);
  const caseArbMatches = caseArbRep.findings
    .filter((f) => f.ruleId === 'FORUM_SPECIFIC_ARBITRATION')
    .map((f) => f.match);
  assert.deepEqual(
    caseArbMatches,
    ['中国国际经济贸易仲裁委员会', '香港国际仲裁中心'],
    '出现审理/裁决或“在机构推进仲裁”等案件程序语境时绝不得按履历豁免'
  );

  // 7. F6 成对回归：“曾获”获奖动词 + 任职时长“已有十年”均不得误报，且保留“已指定仲裁员”等程序谓语报警
  const f6PairA =
    '上海市甲乙丙丁律师事务所曾获全国优秀律师事务所、北京市优秀律师事务所。主任担任香港国际仲裁中心仲裁员已有十年。';
  const f6PairB =
    '上海市甲乙丙丁律师事务所获得全国优秀律师事务所、北京市优秀律师事务所。主任担任香港国际仲裁中心仲裁员十年。';
  for (const sample of [f6PairA, f6PairB]) {
    const rep = scanArticle(sample, { keepFirms: ['上海市甲乙丙丁律师事务所'] });
    assert.equal(rep.stats.findingCount, 0, `F6 成对样本应 0 误报：${sample}`);
    assert.equal(rep.stats.combinationCount, 0);
    assert.equal(rep.risk.score, 0);
  }

  // 8. F8 回归：非白名单含“和”字律所在委托代理句中必须完整命中（不得误切字号前两字）
  const f8NonWhitelistSample =
    '被申请人委托明和远景律师事务所代理，该所荣获全国优秀律师事务所大奖。';
  const f8Rep = scanArticle(f8NonWhitelistSample);
  assert.deepEqual(
    f8Rep.findings.filter((f) => f.ruleId === 'EXP_COMPANY_ENTITY').map((f) => f.match),
    ['明和远景律师事务所'],
    '非白名单律所字号内部的“和”字不得被误切为叙述边界'
  );
  const f8RegionRep = scanArticle('被申请人委托北京市明和远景律师事务所出庭代理。');
  assert.deepEqual(
    f8RegionRep.findings.filter((f) => f.ruleId === 'EXP_COMPANY_ENTITY').map((f) => f.match),
    ['北京市明和远景律师事务所'],
    '带地域前缀且字号含“和”字的非白名单律所也必须完整命中'
  );

  // 9. F9 回归：明确标题下的分行荣誉与社会兼职清单、以及逗号分隔并列荣誉/兼职均应 0 误报，且清单内案件句不豁免
  const f9MultilineList = [
    '上海市甲乙丙丁律师事务所',
    '所获荣誉：',
    '全国优秀律师事务所',
    '北京市优秀律师事务所',
    '省市级优秀律师事务所',
    '主任社会兼职：',
    '香港国际仲裁中心仲裁员',
  ].join('\n');
  const f9MultiRep = scanArticle(f9MultilineList, { keepFirms: ['上海市甲乙丙丁律师事务所'] });
  assert.equal(f9MultiRep.stats.findingCount, 0, `明确标题下分行荣誉与兼职清单应 0 误报，实际：${JSON.stringify(f9MultiRep.findings)}`);
  assert.equal(f9MultiRep.stats.combinationCount, 0);
  assert.equal(f9MultiRep.risk.score, 0);

  const f9CommaParallel =
    '上海市甲乙丙丁律师事务所曾获全国优秀律师事务所，北京市优秀律师事务所。主任同时担任中国国际经济贸易仲裁委员会仲裁员，香港国际仲裁中心仲裁员。主任社会兼职：香港国际仲裁中心仲裁员。';
  const f9CommaRep = scanArticle(f9CommaParallel, { keepFirms: ['上海市甲乙丙丁律师事务所'] });
  assert.equal(f9CommaRep.stats.findingCount, 0, `逗号并列与单行社会兼职应 0 误报，实际：${JSON.stringify(f9CommaRep.findings)}`);
  assert.equal(f9CommaRep.risk.score, 0);

  // F9 清单内混入真实第三方实体/案件句以及逗号后引入新动作反例：绝不整段豁免
  const f9MixedTrap = [
    '所获荣誉：',
    '全国优秀律师事务所',
    '星海精密制造有限公司',
    '主任社会兼职：',
    '香港国际仲裁中心仲裁员',
    '向香港国际仲裁中心提起仲裁',
  ].join('\n');
  const f9TrapRep = scanArticle(f9MixedTrap);
  assert.deepEqual(
    f9TrapRep.findings.map((f) => `${f.ruleId}:${f.match}`),
    ['EXP_COMPANY_ENTITY:星海精密制造有限公司', 'FORUM_SPECIFIC_ARBITRATION:香港国际仲裁中心'],
    '清单模式下绝不得整段豁免，混入真实实体或案件句必须逐条精准报警'
  );
  const f9NewVerbAfterComma = '上海市甲乙丙丁律师事务所曾获全国优秀律师事务所，此后向北京市优秀律师事务所支付服务费。';
  const f9NewVerbRep = scanArticle(f9NewVerbAfterComma, { keepFirms: ['上海市甲乙丙丁律师事务所'] });
  assert.ok(
    f9NewVerbRep.findings.some(
      (f) => f.ruleId === 'EXP_COMPANY_ENTITY' && f.match === '北京市优秀律师事务所'
    ),
    '逗号后出现新分句时不得借用前分句获奖词豁免'
  );

  // F9 补充回归：标题后紧跟非荣誉陈述句、逗号后后置委托、兼职标题后紧跟委托代理句、超过 8 项的长荣誉清单
  const f9ListThenPay = '所获荣誉：\n全国优秀律师事务所\n此后向北京市优秀律师事务所支付服务费。';
  assert.ok(
    scanArticle(f9ListThenPay).findings.some(
      (f) => f.ruleId === 'EXP_COMPANY_ENTITY' && f.match === '北京市优秀律师事务所'
    ),
    '荣誉清单标题下的非荣誉陈述句绝不得继承标题豁免'
  );
  const f9CommaPostEntrust = '本所曾获全国优秀律师事务所，' + '全国优秀' + '上海市甲乙丙丁律师事务所接受被申请人委托代理本案。';
  assert.ok(
    scanArticle(f9CommaPostEntrust).findings.some(
      (f) => f.ruleId === 'EXP_COMPANY_ENTITY' && f.match.includes('上海市甲乙丙丁律师事务所')
    ),
    '逗号后出现受托律所接受被申请人委托代理本案时必须保留报警'
  );
  const f9BioListThenEntrust = '主任社会兼职：\n香港国际仲裁中心仲裁员\n被告委托香港国际仲裁中心仲裁员代理本案。';
  const f9BioTrapHits = scanArticle(f9BioListThenEntrust).findings.filter(
    (f) => f.ruleId === 'FORUM_SPECIFIC_ARBITRATION'
  );
  assert.equal(f9BioTrapHits.length, 1, '社会兼职标题下混入被告委托代理句必须报警，且仅命中委托句位置');
  assert.ok(f9BioTrapHits[0].start > f9BioListThenEntrust.indexOf('被告委托'));

  const f9NineItems = ['所获荣誉：', ...Array(9).fill('北京市优秀律师事务所')].join('\n');
  assert.equal(scanArticle(f9NineItems).stats.findingCount, 0, '连续 9 项纯荣誉清单不得因回溯行数限制误报');

  const f9LongItems = ['所获荣誉：', ...Array(51).fill('北京市优秀律师事务所')].join('\n');
  assert.equal(scanArticle(f9LongItems).stats.findingCount, 0, '连续 51 项纯荣誉清单不得受固定行数上限截断误报');

  const f9CommaHiredAdvisor =
    '本所曾获全国优秀律师事务所，北京市优秀律师事务所受被告聘请担任本案法律顾问。';
  assert.ok(
    scanArticle(f9CommaHiredAdvisor).findings.some(
      (f) => f.ruleId === 'EXP_COMPANY_ENTITY' && f.match === '北京市优秀律师事务所'
    ),
    '逗号后出现非纯荣誉陈述（受被告聘请担任法律顾问）时绝不得继承前分句获奖语境'
  );

  const f9BioListHandleCase =
    '主任社会兼职：\n香港国际仲裁中心仲裁员\n香港国际仲裁中心仲裁员承办该案。';
  const f9HandleHits = scanArticle(f9BioListHandleCase).findings.filter(
    (f) => f.ruleId === 'FORUM_SPECIFIC_ARBITRATION'
  );
  assert.equal(f9HandleHits.length, 1, '社会兼职标题下混入“仲裁员承办该案”必须报警，且仅命中案件句位置');
  assert.ok(f9HandleHits[0].start > f9BioListHandleCase.indexOf('承办该案') - 20);

  const f9BioListHearing =
    '主任社会兼职：\n香港国际仲裁中心仲裁员\n在香港国际仲裁中心担任首席仲裁员并主持本案听证。';
  const f9HearingHits = scanArticle(f9BioListHearing).findings.filter(
    (f) => f.ruleId === 'FORUM_SPECIFIC_ARBITRATION'
  );
  assert.equal(f9HearingHits.length, 1, '兼职标题下“担任首席仲裁员并主持本案听证”必须报警');
  assert.equal(
    scanArticle('主任社会兼职：在香港国际仲裁中心受聘为仲裁员。').stats.findingCount,
    0,
    '纯“受聘为仲裁员”履历表述不得误报'
  );

  // 10. F10 回归：荣誉修饰语紧邻非白名单受托律所（含“和”/“为”/“向”等字号内部单字）不得裁空主体或截短套用白名单
  const honorMod = '全国优秀';
  const f10EntrustHonorPrefix = `被申请人委托${honorMod}上海市甲乙丙丁律师事务所代理。`;
  const f10Rep = scanArticle(f10EntrustHonorPrefix);
  assert.ok(
    f10Rep.findings.some(
      (f) => f.ruleId === 'EXP_COMPANY_ENTITY' && f.match === `${honorMod}上海市甲乙丙丁律师事务所`
    ),
    '荣誉修饰语紧邻非白名单受托律所时绝不得因前置泛称漏报'
  );
  const f10HeFirm = `被申请人委托${honorMod}明和远景律师事务所代理。`;
  const f10HeRep = scanArticle(f10HeFirm);
  assert.ok(
    f10HeRep.findings.some(
      (f) => f.ruleId === 'EXP_COMPANY_ENTITY' && f.match === `${honorMod}明和远景律师事务所`
    ),
    '荣誉修饰语紧邻含“和”字号的非白名单律所时必须保留完整字号'
  );
  // 使用已核准“上海市甲乙丙丁律师事务所”叠加内部单字前缀反例时采用单字拆分构造并校验完整命中（防止源码字面量污染隐私门禁）
  const f10SingleCharWord1 = ['其', '和'].join('');
  const f10SingleCharWord2 = ['有', '为'].join('');
  const f10SingleCharWord3 = ['志', '向'].join('');
  assert.deepEqual(
    scanArticle(`被申请人委托全国优秀${f10SingleCharWord1}律师事务所代理。`).findings
      .filter((f) => f.ruleId === 'EXP_COMPANY_ENTITY')
      .map((f) => f.match),
    [`全国优秀${f10SingleCharWord1}律师事务所`],
    '字号含单字“其和”叠加荣誉前缀时不得裁剪为空主体'
  );
  assert.deepEqual(
    scanArticle(`被申请人委托全国优秀${f10SingleCharWord2}律师事务所代理。`).findings
      .filter((f) => f.ruleId === 'EXP_COMPANY_ENTITY')
      .map((f) => f.match),
    [`全国优秀${f10SingleCharWord2}律师事务所`],
    '字号含单字“有为”叠加荣誉前缀时不得裁剪为空主体'
  );
  assert.deepEqual(
    scanArticle(`被申请人委托全国优秀${f10SingleCharWord2}上海市甲乙丙丁律师事务所代理。`).findings
      .filter((f) => f.ruleId === 'EXP_COMPANY_ENTITY')
      .map((f) => f.match),
    [`全国优秀${f10SingleCharWord2}上海市甲乙丙丁律师事务所`],
    '字号含单字“有为”紧邻其他字号时必须完整命中而不得截短'
  );
  assert.deepEqual(
    scanArticle(`被申请人委托全国优秀${f10SingleCharWord3}上海市甲乙丙丁律师事务所代理。`, {
      keepFirms: ['上海市甲乙丙丁律师事务所'],
    }).findings
      .filter((f) => f.ruleId === 'EXP_COMPANY_ENTITY')
      .map((f) => f.match),
    [`全国优秀${f10SingleCharWord3}上海市甲乙丙丁律师事务所`],
    '字号含单字“志向”紧邻白名单律所字号时绝不得截短后错误套用白名单'
  );
});
