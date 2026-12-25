#!/usr/bin/env node
/**
 * legal-pr-anonymizer — Zero-dependency deterministic anti-reidentification scanner
 *
 * Scans Chinese law firm PR articles / case briefings for:
 *   1. Explicit identifiers (entity names, project names, case numbers, stock codes, PII)
 *   2. Exact timeline anchors & multi-point timeline chains (preserving day granularity)
 *   3. Proprietary corporate/industry mechanisms (e.g., multi-level audit terminology)
 *   4. Specific arbitration/court forum + public judicial linkage actions
 *   5. Scale/amount, exact percentages/ratios & sector combinations
 *   6. Media/image/screenshot leakage hints
 *
 * Whitelist design:
 *   - Whitelist spans (`--keep-lawyers`, `--keep-firms`) are locked BEFORE prose trimming
 *     so internal conjunctions (e.g. "和", "与") inside a whitelisted law firm name are
 *     never sliced across, while non-whitelisted party entities in the exact same sentence
 *     are still accurately flagged.
 *
 * Output safety design:
 *   - Default output mode uses exclusive creation (`flag: 'wx'`) so existing files are never
 *     accidentally overwritten.
 *   - Even with `--overwrite`, writing to the same physical file as `--input` or `--compare`
 *     is blocked via realpath, case-insensitive Windows path normalization, and fs.stat dev/ino.
 *
 * Pure local, zero network calls, zero third-party runtime dependencies, read-only on inputs.
 */

import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const DEFAULT_RULES_PATH = path.resolve(__dirname, '../references/fingerprints.json');

const SEVERITY_WEIGHT = Object.freeze({
  high: 25,
  medium: 12,
  low: 5,
});

const SEVERITY_RANK = Object.freeze({
  high: 3,
  medium: 2,
  low: 1,
});

const COMBO_WEIGHT = Object.freeze({
  high: 28,
  medium: 14,
});

const COMPANY_SUFFIX_RE =
  /(?:(?:有限责任公司|股份有限公司|集团有限公司|股权投资有限公司|投资管理有限公司|资产管理有限公司|基金管理有限公司|信托有限公司|投资有限公司|置业有限公司|房地产开发有限公司|地产开发有限公司|商业管理有限公司|工程局有限公司|建工集团有限公司|建筑工程有限公司|精密制造有限公司|生物医药有限公司|医疗科技有限公司|信息技术有限公司|新能源有限公司|科技有限公司|建设有限公司|开发有限公司|控股有限公司|有限公司)(?:(?:(?![与及或的在向由被对就、，。；]|银行|公司)[\u4e00-\u9fa5]){1,8}(?:分公司|支公司|分行|支行|营业部))?|有限合伙企业|合伙企业(?:（有限合伙）|\(有限合伙\))?|银行(?!有限责任公司|(?:股份|集团|责任)?有限公司)(?:(?:(?![与及或的在向由被对就、，。；]|银行|公司)[\u4e00-\u9fa5]){1,8}(?:分行|支行|营业部))?|律师事务所(?:(?:(?![与及或的在向由被对就、，。；]|律所|事务所|公司)[\u4e00-\u9fa5]){1,6}分所)?|分公司|支公司)$/;

const GENERIC_COMPANY_ONLY_RE =
  /^(?:股权投资|产业投资|创业投资|私募股权|有限|普通|特殊普通)?合伙企业(?:（有限合伙）|\(有限合伙\))?$/;

const LAW_FIRM_BRANCH_SUFFIX_RE = /^[\u4e00-\u9fa5]{1,6}分所$/;

const PERSON_ROLE_PREFIX_RE =
  /^(?:法定代表人|实际控制人|实控人|创始人|联合创始人|董事长|副董事长|总经理|联系人|对接人|负责人|原告|被告|申请人|被申请人|第三人|案外人|委托人|当事人|担保人|保证人|借款人|出借人)[:：\s]*/;

const PERSON_PLACEHOLDER_RE = /^[\u4e00-\u9fa5]某{1,2}$/;

const GENERIC_PERSON_ROLE_VALUE_RE =
  /^(?:某|该|涉案|相关|自然人|申请人|被申请人|原告|被告|投资方|标的公司|许可方|被许可方|企业|公司|集团|单位|机构|部门|未知|待定|无|空|详见|同上|略|待补充|依法|已经|应当|应该|要求|主张|提出|提交|支持|承担|支付|拒绝|同意|确认|履行|违约|变更|解除|终止|起诉|上诉|申请|答辩|抗辩|反诉|反请求|抵销|辩称|诉称|签署|签订|委托|代理|代表|负责|管理|审批|审核|复核|决策|表决|持股|出资|转让|回购|交割|交付|移交|验收|备案|开业|上市|融资|并购|破产|清算|重组|注销|吊销|失联|配合|协助|沟通|协商|磋商|和解|调解|仲裁|诉讼|执行|保全|异议|复议|撤裁|身份|资格|权限|签字|盖章|印章|名义|本人|配偶|亲属|家属|关联|团队|内部|股东|董事|监事|高管|员工|人员|方面|一方|双方|各方|所在|所属|所有|持有|控制|实际|名下|银行|账户|财产|资产|股权|股份|权益|利益|权利|义务|责任|行为|事实|证据|材料|文件|合同|协议|条款|约定|承诺|保证|担保|电话|手机|邮箱|地址|住址|方式|信息|名单|人数|比例|金额|款项|费用|利息|违约金|律师|律所|及其|以及|与其|或者|还是|并非|不是|不得|不能|无需|未予|尚未|一直|长期|多次|多轮|正式|全面|最终|共同|连带|分别|单独|自行|自主|主动|被动|直接|间接|同时|同步|期间|之后|之前|以内|以上|以下|范围|标准|依据|基础|理由|结果|裁决|判决|认为|指出|强调|明确|说明|告知|通知|催告|发函|回函|起草|审查|梳理|拆解|呈现|突破|推动|促成|获胜|胜诉|败诉|撤诉|结案|享有|取得|获得|承建|涉及|未能|无法|仍未|暂未|早已|陆续|先后|各自|逐项|逐层|系统|深入|持续|及时|妥善|严格|充分|有效|合理|合法|合规|依约|如期|按期|逾期|到期|欠付|拖欠|未付|已付|实付|应付|多付|少付|退还|返还|赔偿|补偿|给付|清偿|偿还|归还|受让|增资|减资|控股|参股|质押|冻结|查封|扣押|划拨|拍卖|变卖|抵债|过户|登记|撤销|撤回|中止|恢复|终结|驳回|采纳|认定|判令|裁定|签收|送达|公告|披露|保密|授权|许可|独占|排他|普通|续期|续签|启动|发起|其余|其他|上述|前述|本案|于是|于今|于此|于以|向仲|向法|向贵|向我|和平|和同|为此|为了|为其|为实现|为彻底|为打破|由此|由于|由其|对此|对于|对方|与此|与其|与之|经过|经多|经历|按照|按约|因此|因为|均系|均为)/;

const ADMIN_REGION_PREFIX_RE =
  /^(?:中国|北京市|上海市|天津市|重庆市|广东省|江苏省|浙江省|山东省|四川省|湖北省|湖南省|河南省|河北省|陕西省|福建省|安徽省|辽宁省|吉林省|黑龙江省|山西省|江西省|广西壮族自治区|云南省|贵州省|海南省|甘肃省|青海省|宁夏回族自治区|新疆维吾尔自治区|内蒙古自治区|西藏自治区)?(?:[\u4e00-\u9fa5]{2,5}(?:市|区|县))?$/;

const MULTI_CHAR_CLAUSE_BOUNDARY_RE =
  /^.*?(?:连续多年获得|多次获得|曾荣获|屡获|连获|曾获|获授|获颁|获选|评获|获得者|获奖者|获得|获评|荣获|荣膺|斩获|入选|入围|蝉联|授予|评为|评定为|开户行为|开户行|监管账户|设立|成立|组建|作为|旗下|及其|由其|包括|包含|覆盖|泛称|涉及|代理人|代理|代表|协助|受托|受聘|委托人|委托|申请人|被申请人|原告|被告|第三人|合伙人|主办律师|经办律师|律师(?!事务所)|本案中|本案|就其与|及其与|与其|关于|针对|请求|要求|起诉|上诉|反诉|主张|支付|偿还|返还|赔偿|签署|签订|通过|经过|是一家|是一|均系|均为|系|若|由|被|对|与|及|诉|就|在|经|自|从|于|将|把|给|含|[（(])/;

const GUARDED_CONJ_BOUNDARY_RE = /^(.*?)(和|为|向)/;

const VALID_SINGLE_CHAR_BEFORE_RE =
  /^(?:其|我|你|他|她|它|本人|双方|各方|甲方|乙方|丙方|该|某|此后|随后|其后|之后|此前|早前|进而|依法|正式|已|亦|另|仅)$|(?:公司|企业|银行|分行|支行|营业部|律所|事务所|法院|仲裁委|仲裁院|医院|学院|大学|中心|集团|基金|信托|合伙|申请人|被申请人|原告|被告|第三人|委托人|当事人|代理人|实控人|法定代表人|律师|合伙人|主任|团队|一案|案件|纠纷|合同|协议|项目|资金|账户|金额|款项|股权|股份|技术|研发|合作|业务|服务)$/;

const LAW_FIRM_REGION_HONOR_RE =
  /^(?:全国|国家|国家级|中国|中华全国|全省|全市|省市级|省级|市级|区级|地市级|[\u4e00-\u9fa5]{2,6}(?:省|市|区|县|自治区))(?:优秀|十佳|百强|先进|模范|示范|星级|五星级?|四星级?|文明|诚信示范)(?:涉外|商事|刑事|合规|知识产权|建筑|金融|争议解决|国际仲裁|仲裁|精品|品牌|综合|专业)?律师事务所$/;

const LAW_FIRM_AWARD_TITLE_RE =
  /^(?:(?:\d{4}年?)?年度|最佳|卓越|杰出|领先|备受关注|值得推荐|最具影响力|最具潜力)(?:国际仲裁|商事仲裁|仲裁|争议解决|商事|诉讼|公司|并购|资本市场|知识产权|金融|银行|建筑|房地产|涉外|合规|破产|海事|劳动|税务|科技|中国区|中国|华东|华南|华北|亚太|亚洲|最佳|卓越|杰出|综合|精品|品牌|专业|最具影响力|最具潜力|备受关注|值得推荐){0,3}律师事务所$/;

const LAW_FIRM_HONOR_PREV_CONTEXT_RE =
  /(?:曾荣获|屡获|连获|曾获|获授|获颁|获选|评获|获得|获评|荣获|荣膺|斩获|入选|入围|蝉联|授予|评为|评定为|荣登|上榜|榜单|奖项|大奖|荣誉|称号|ALB|Legal\s*500|钱伯斯|Chambers|商法|IFLR|Benchmark|Asialaw)/i;

const LAW_FIRM_HONOR_NEXT_CONTEXT_RE =
  /^[”"'’》）】\s]*(?:大奖|奖|榜单|榜|入围|上榜|荣誉|称号|评选|提名|奖项|殊荣|等荣誉|等称号)/;

const LAW_FIRM_HONOR_TAIL_ONLY_RE =
  /^[”"'’》）】\s]*(?:(?:大奖|奖|榜单|榜|入围|上榜|荣誉|称号|评选|提名|奖项|殊荣|等荣誉|等称号|等)[”"'’》）】\s]*)?[。；;、，,\s]*$/;

const LAW_FIRM_NON_HONOR_AGENT_PREV_RE =
  /(?:委托|聘请|聘用|选聘|指派|由|代理|代表|相对方|对方|申请人|被申请人|原告|被告)[\u4e00-\u9fa5\s]{0,6}$/;

const LAW_FIRM_NON_HONOR_AGENT_NEXT_RE =
  /(?:代理|代表|出庭|承办|出具|提起|申请|接受|受托|委托|应诉|起诉|作为|协助|提供法律服务|参与|支付|签署|签订|办理|交割)/;

const LAW_FIRM_HONOR_VERB_SUFFIX_RE =
  /(?:曾荣获|屡获|连获|曾获|获授|获颁|获选|评获|获得|获评|荣获|荣膺|斩获|入选|入围|蝉联|授予|评为|评定为|荣登|上榜)[\u4e00-\u9fa5“"'《（(\s]{0,8}$/;

const ARB_CASE_PREV_STRICT_RE =
  /(?:向|提交至|诉至|起诉至|申请至|受理于|审理于|裁决于|由|经|委托|聘请|聘用|指派|代理|代表|被告|原告|申请人|被申请人|第三人)[\u4e00-\u9fa5\s]{0,6}$/;

const ARB_CASE_PREV_ATTR_RE =
  /(?:受理|审理|立案|裁决|管辖|提起|申请|涉及|涉案|本案|该案|被告|原告|申请人|被申请人|委托|代理)(?:本案|该案|涉案|此案|上述争议|仲裁|争议)?(?:的|之)?[\u4e00-\u9fa5\s]{0,4}$/;

const ARB_BIO_VERB_SUFFIX_RE =
  /(?:同时担任|担任|兼任|出任|受聘为?|聘任为?|获聘为?|获任|入选|列入|现任|曾任)[\u4e00-\u9fa5\s]{0,6}$/;

const ARB_CASE_NEXT_OVERRIDE_RE =
  /(?:受理|审理|立案|开庭|组庭|指定|委任|作出|裁决|仲裁庭|裁定|通知|决定|提起仲裁|申请仲裁|商事仲裁案|仲裁案|支持了|驳回了|财产保全|撤裁|撤销裁决|不予执行|处理(?:本|该|此|涉)?案|承办(?:本|该|此|涉)?案|主持(?:本|该|此|涉)?案|听证|就本案|就该案|就某|委托|代理|代表|出庭|起诉|应诉|反诉|反请求|交涉|谈判|被告|原告|申请人|被申请人)/;

const ARB_BIO_ROLE_PURE_TAIL_RE =
  /^\s*(?:的)?\s*(?:(?:仲裁|国际|争议解决|调解|专家|咨询|专业|审查|纪律|女性|青年|海事|金融|知识产权|建设工程|建设|商事|合规|法务|大中华区|亚洲|中国|华东|华南|华北|分会|中心|俱乐部|委员会|工作组|理事会|秘书处|[A-Za-z0-9·\-—（）()、\s]){0,24})?(?:在册仲裁员|外籍仲裁员|首席仲裁员|特邀仲裁员|仲裁员|专家咨询委员会?委员|专业委员会?(?:主任|副主任|委员)|委员会?(?:主任|副主任|委员|主席|副主席)|联席主席|大中华区主席|执行主席|主席|副主席|常务理事|副理事长|理事长|理事|特邀调解员|调解员|高级顾问|法律顾问|顾问|专家|观察员|会员|成员|委员)(?:名册|资格|名单|身份)?(?:（[^）]{1,16}）|\([^)]{1,16}\))?(?:已有?[一二三四五六七八九十百\d]+余?年|[一二三四五六七八九十百\d]+余?年)?(?:\s*(?:及|以及|和|与|并)\s*[\u4e00-\u9fa5A-Za-z0-9·\-—（）()\s]{0,28}(?:仲裁员|委员|主席|副主席|理事|顾问|调解员|专家)(?:名册|资格|名单|身份)?)?[”"'’》）】\s。；;、，,]*$/;

const ARB_BIO_ROLE_DIRECT_AFTER_RE =
  /^\s*(?:的)?\s*(?:(?:仲裁|国际|争议解决|调解|专家|咨询|专业|审查|纪律|女性|青年|海事|金融|知识产权|建设工程|建设|商事|合规|法务|大中华区|亚洲|中国|华东|华南|华北|分会|中心|俱乐部|委员会|工作组|理事会|秘书处|[A-Za-z0-9·\-—（）()、\s]){0,24})?(?:在册仲裁员|外籍仲裁员|首席仲裁员|特邀仲裁员|仲裁员|专家咨询委员会?委员|专业委员会?(?:主任|副主任|委员)|委员会?(?:主任|副主任|委员|主席|副主席)|联席主席|大中华区主席|执行主席|主席|副主席|常务理事|副理事长|理事长|理事|特邀调解员|调解员|高级顾问|法律顾问|顾问|专家|观察员|会员|成员|委员)(?:名册|资格|名单|身份)?/;

const ARB_BIO_VERB_AFTER_RE =
  /^\s*(?:同时)?(?:担任|兼任|出任|受聘为|聘任为|获聘为|获任|任)\s*(?:该(?:院|委|中心|机构))?(?:(?:仲裁|专家|咨询|专业|女性|青年|国际|大中华区|中国|委员会|俱乐部|理事会|[A-Za-z0-9·\-—（）()\s]){0,16})?(?:在册仲裁员|外籍仲裁员|首席仲裁员|特邀仲裁员|仲裁员|联席主席|大中华区主席|执行主席|主席|副主席|委员|理事|顾问|调解员|专家)(?:名册|资格|名单|身份)?(?:（[^）]{1,16}）|\([^)]{1,16}\))?(?:已有?[一二三四五六七八九十百\d]+余?年|[一二三四五六七八九十百\d]+余?年)?[”"'’》）】\s。；;、，,]*$/;

const ARB_BIO_DIRECT_ANCHOR_RE =
  /(?:同时担任|担任|兼任|出任|受聘|聘任|获聘|获任|入选|列入|现任|曾任|系|荣登|上榜|名册|资格|榜单|社会兼职|社会职务|社会任职|兼职职务|行业职务|兼职)/;

const PARALLEL_CLAUSE_PREFIX_RE = /^[以及和并同时还亦且“"'《（(\-\*•\d.、\s]*$/;

const ARB_BIO_PERSON_LEAD_RE =
  /(?:创始合伙人|高级合伙人|管理合伙人|合伙人|主任|副主任|主办律师|经办律师|执业律师|律师|顾问|其|本人)/;

function getSentenceWindow(text, start, end) {
  let sStart = start;
  while (sStart > 0 && !/[。！？!?\n]/.test(text[sStart - 1])) {
    sStart -= 1;
  }
  let sEnd = end;
  while (sEnd < text.length && !/[。！？!?\n]/.test(text[sEnd])) {
    sEnd += 1;
  }
  let cStart = start;
  while (cStart > sStart && !/[；;，,、]/.test(text[cStart - 1])) {
    cStart -= 1;
  }
  let cEnd = end;
  while (cEnd < sEnd && !/[；;，,、]/.test(text[cEnd])) {
    cEnd += 1;
  }
  let listStart = start;
  while (listStart > sStart && !/[；;，,]/.test(text[listStart - 1])) {
    listStart -= 1;
  }
  let listEnd = end;
  while (listEnd < sEnd && !/[；;，,]/.test(text[listEnd])) {
    listEnd += 1;
  }
  return {
    sentenceBefore: text.slice(sStart, start),
    sentenceAfter: text.slice(end, sEnd),
    clauseBefore: text.slice(cStart, start),
    clauseAfter: text.slice(end, cEnd),
    listBefore: text.slice(listStart, start),
    listAfter: text.slice(end, listEnd),
  };
}

const HONOR_LIST_HEADING_RE =
  /^(?:[#*\-\s]*)(?:所获荣誉|主要荣誉|律所荣誉|荣誉奖项|所获奖项|荣誉资质|行业荣誉|荣誉称号|主要奖项)[:：\s]*$/;

const BIO_LIST_HEADING_RE =
  /^(?:[#*\-\s]*)(?:[\u4e00-\u9fa5]{0,8}(?:社会兼职|社会职务|兼职职务|行业职务|仲裁员兼职|专业兼职|个人履历|社会任职))[:：\s]*$/;

const LIST_ITEM_FORBIDDEN_CASE_RE =
  /(?:受理|审理|裁决|立案|委托|代理|提起|申请|被申请人|申请人|原告|被告|起诉|财产保全|撤裁)/;

function hasPrecedingListHeading(fullText, start, headingRe) {
  let lineStart = start;
  while (lineStart > 0 && fullText[lineStart - 1] !== '\n') {
    lineStart -= 1;
  }
  let cursor = lineStart - 1;
  while (cursor >= 0) {
    if (fullText[cursor] === '\r') {
      cursor -= 1;
    }
    let prevStart = cursor;
    while (prevStart > 0 && fullText[prevStart - 1] !== '\n') {
      prevStart -= 1;
    }
    const lineText = fullText.slice(prevStart, cursor + 1).trim();
    if (!lineText) {
      return false;
    }
    if (headingRe.test(lineText)) {
      return true;
    }
    // Only traverse short clean list items without case/agency verbs
    if (lineText.length > 48 || LIST_ITEM_FORBIDDEN_CASE_RE.test(lineText)) {
      return false;
    }
    // Stop if another unrelated heading line is encountered
    if (/[:：]$/.test(lineText)) {
      return false;
    }
    cursor = prevStart - 2;
  }
  return false;
}

function isLawFirmHonorTitle(value, fullText, start, end) {
  if (!value.endsWith('律师事务所')) return false;
  const isRegionHonor = LAW_FIRM_REGION_HONOR_RE.test(value);
  const isAwardTitle = LAW_FIRM_AWARD_TITLE_RE.test(value);
  if (!isRegionHonor && !isAwardTitle) return false;

  const { sentenceBefore, clauseBefore, clauseAfter, listBefore, listAfter } = getSentenceWindow(
    fullText,
    start,
    end
  );

  // Explicit entrustment / representation context in the same clause always takes priority
  if (
    (LAW_FIRM_NON_HONOR_AGENT_PREV_RE.test(clauseBefore) &&
      !LAW_FIRM_HONOR_VERB_SUFFIX_RE.test(clauseBefore)) ||
    (!LAW_FIRM_HONOR_NEXT_CONTEXT_RE.test(clauseAfter) &&
      LAW_FIRM_NON_HONOR_AGENT_NEXT_RE.test(clauseAfter.slice(0, 16)))
  ) {
    return false;
  }

  // 1. Direct honor context in the same clause or enumeration list (no cross-clause bleed from later clauses)
  const hasDirectHonorContext =
    LAW_FIRM_HONOR_PREV_CONTEXT_RE.test(listBefore) ||
    LAW_FIRM_HONOR_NEXT_CONTEXT_RE.test(clauseAfter) ||
    /(?:等荣誉|等称号|入围榜单|大奖)/.test(listAfter);
  if (hasDirectHonorContext) {
    return true;
  }

  // 2. Comma-separated parallel honor items within the same sentence when current clause is a pure honor item
  //    (no leading prose and no trailing non-honor predicate) preceded by an honor verb without case/agency verbs
  if (
    PARALLEL_CLAUSE_PREFIX_RE.test(clauseBefore) &&
    LAW_FIRM_HONOR_TAIL_ONLY_RE.test(clauseAfter) &&
    LAW_FIRM_HONOR_PREV_CONTEXT_RE.test(sentenceBefore) &&
    !LIST_ITEM_FORBIDDEN_CASE_RE.test(sentenceBefore)
  ) {
    return true;
  }

  // 3. Multi-line honor list directly under an explicit honor heading (e.g. "所获荣誉：")
  //    Current line itself must be a clean honor list item (no extra leading prose or trailing actions).
  if (
    PARALLEL_CLAUSE_PREFIX_RE.test(clauseBefore) &&
    LAW_FIRM_HONOR_TAIL_ONLY_RE.test(clauseAfter) &&
    hasPrecedingListHeading(fullText, start, HONOR_LIST_HEADING_RE)
  ) {
    return true;
  }

  return false;
}

function isArbitrationBioRoleContext(fullText, start, end) {
  const { sentenceBefore, clauseBefore, clauseAfter, listBefore } = getSentenceWindow(
    fullText,
    start,
    end
  );

  // Case context before or after the institution always takes precedence
  if (
    (ARB_CASE_PREV_STRICT_RE.test(clauseBefore) && !ARB_BIO_VERB_SUFFIX_RE.test(clauseBefore)) ||
    ARB_CASE_PREV_ATTR_RE.test(clauseBefore) ||
    ARB_CASE_NEXT_OVERRIDE_RE.test(clauseAfter)
  ) {
    return false;
  }

  // Case A: "...在<仲裁机构>担任仲裁员/委员/主席..."
  if (ARB_BIO_VERB_AFTER_RE.test(clauseAfter)) {
    const hasBioSubject =
      ARB_BIO_PERSON_LEAD_RE.test(listBefore) ||
      ARB_BIO_DIRECT_ANCHOR_RE.test(listBefore) ||
      hasPrecedingListHeading(fullText, start, BIO_LIST_HEADING_RE);
    return hasBioSubject;
  }

  // Case B: "...担任<仲裁机构>[下属组织]仲裁员/委员/联席主席..."
  // If immediately preceded by "在" without a following role verb, treat as forum location (do not exempt)
  if (/在[\u4e00-\u9fa5\s]{0,2}$/.test(clauseBefore)) {
    return false;
  }
  if (!ARB_BIO_ROLE_DIRECT_AFTER_RE.test(clauseAfter)) {
    return false;
  }
  // 1. Multi-line bio role list directly under an explicit bio heading (e.g. "主任社会兼职：")
  //    Current line itself must be a pure role list item (no extra leading prose or trailing actions).
  if (
    PARALLEL_CLAUSE_PREFIX_RE.test(clauseBefore) &&
    ARB_BIO_ROLE_PURE_TAIL_RE.test(clauseAfter) &&
    hasPrecedingListHeading(fullText, start, BIO_LIST_HEADING_RE)
  ) {
    return true;
  }
  // 2. Same comma/semicolon-bounded parallel role list without case-action verbs
  if (!/(?:受理|审理|裁决|立案|代理|提起|申请|确认)/.test(listBefore)) {
    if (
      ARB_BIO_ROLE_PURE_TAIL_RE.test(clauseAfter) &&
      ARB_BIO_DIRECT_ANCHOR_RE.test(`${listBefore}${clauseAfter}`)
    ) {
      return true;
    }
  }
  // 3. Comma-separated parallel bio roles within the same sentence when current clause is a pure role item
  //    and preceded by an explicit bio verb without intervening case/agency verbs
  if (
    PARALLEL_CLAUSE_PREFIX_RE.test(clauseBefore) &&
    ARB_BIO_ROLE_PURE_TAIL_RE.test(clauseAfter) &&
    ARB_BIO_DIRECT_ANCHOR_RE.test(sentenceBefore) &&
    !/(?:受理|审理|裁决|立案|代理|提起|申请|确认|委托|起诉|诉称|辩称)/.test(sentenceBefore)
  ) {
    return true;
  }
  return false;
}

export function loadFingerprintConfig(configPath = DEFAULT_RULES_PATH) {
  const raw = fs.readFileSync(configPath, 'utf8');
  return JSON.parse(raw);
}

function escapeRegExp(str) {
  return String(str).replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
}

function buildLineIndex(text) {
  const starts = [0];
  for (let i = 0; i < text.length; i += 1) {
    if (text[i] === '\n') {
      starts.push(i + 1);
    }
  }
  return starts;
}

function offsetToLineCol(lineStarts, offset) {
  let low = 0;
  let high = lineStarts.length - 1;
  while (low <= high) {
    const mid = (low + high) >> 1;
    if (lineStarts[mid] <= offset) {
      low = mid + 1;
    } else {
      high = mid - 1;
    }
  }
  const lineIdx = Math.max(0, high);
  return {
    line: lineIdx + 1,
    column: offset - lineStarts[lineIdx] + 1,
  };
}

function getSnippet(text, start, end, radius = 24) {
  const s = Math.max(0, start - radius);
  const e = Math.min(text.length, end + radius);
  const prefix = s > 0 ? '…' : '';
  const suffix = e < text.length ? '…' : '';
  return `${prefix}${text.slice(s, e).replace(/\r?\n/g, ' ')}${suffix}`;
}

function normalizeList(values) {
  if (!values) return [];
  const rawList = Array.isArray(values) ? values : [values];
  const result = [];
  const seen = new Set();
  for (const item of rawList) {
    for (const piece of String(item).split(/[,，、;；]/)) {
      const trimmed = piece.trim();
      if (trimmed && !seen.has(trimmed)) {
        seen.add(trimmed);
        result.push(trimmed);
      }
    }
  }
  return result;
}

function findWhitelistSpans(text, whitelistTerms, kind) {
  const spans = [];
  const foundTerms = new Set();
  for (const term of whitelistTerms) {
    const re = new RegExp(escapeRegExp(term), 'g');
    let match;
    while ((match = re.exec(text)) !== null) {
      foundTerms.add(term);
      spans.push({
        kind,
        term,
        start: match.index,
        end: match.index + match[0].length,
      });
    }
  }
  return { spans, foundTerms: Array.from(foundTerms) };
}

function findOverlappingWhitelistSpans(start, end, whitelistSpans) {
  return whitelistSpans.filter((span) => start < span.end && end > span.start);
}

function isProtectedByWhitelist(matchStart, matchEnd, matchText, whitelistSpans) {
  for (const span of whitelistSpans) {
    const overlaps = matchStart < span.end && matchEnd > span.start;
    if (!overlaps) continue;
    if (matchStart === span.start && matchEnd === span.end) return span;
    if (matchText === span.term) return span;

    // Exact suffix match with optional administrative region prefix (e.g. "北京市" + whitelisted firm)
    if (span.kind === 'firm' && matchEnd === span.end && matchStart <= span.start) {
      const prefix = matchText.slice(0, span.start - matchStart);
      if (!prefix || ADMIN_REGION_PREFIX_RE.test(prefix)) {
        return span;
      }
    }
    // Whitelisted firm covers a shorter inner match or firm + branch suffix (e.g. "上海市甲乙丙丁律师事务所上海分所")
    if (span.kind === 'firm' && matchStart >= span.start && matchEnd <= span.end) {
      return span;
    }
    if (span.kind === 'firm' && matchStart <= span.start && matchEnd > span.end) {
      const prefix = matchText.slice(0, span.start - matchStart);
      const suffix = matchText.slice(span.end - matchStart);
      if ((!prefix || ADMIN_REGION_PREFIX_RE.test(prefix)) && LAW_FIRM_BRANCH_SUFFIX_RE.test(suffix)) {
        return span;
      }
    }
    if (span.kind === 'lawyer') {
      const roleStripped = matchText.replace(PERSON_ROLE_PREFIX_RE, '').trim();
      if (roleStripped === span.term) {
        return span;
      }
      if (matchText.includes(span.term) && matchText.length <= span.term.length + 4) {
        return span;
      }
    }
  }
  return null;
}

function isLikelyIdCard(value) {
  if (!/^\d{17}[0-9Xx]$/.test(value)) return true;
  const year = Number(value.slice(6, 10));
  const month = Number(value.slice(10, 12));
  const day = Number(value.slice(12, 14));
  return year >= 1900 && year <= 2100 && month >= 1 && month <= 12 && day >= 1 && day <= 31;
}

/**
 * Strip leading prose/role verbs from a regex company match WITHOUT ever slicing across
 * a locked whitelist span boundary (protects firm names containing "和"/"与"/"及" etc.).
 */
function trimCompanyLeadingProse(value, start, whitelistSpans = []) {
  let current = value;
  let offset = start;
  const end = start + value.length;
  const overlapping = findOverlappingWhitelistSpans(start, end, whitelistSpans);

  // 1. If any whitelisted lawyer span appears before the company entity in this match,
  //    advance past the end of that lawyer span first so the lawyer's name can never bleed
  //    into a non-whitelisted company finding.
  let afterLawyerEnd = offset;
  for (const span of overlapping) {
    if (span.kind === 'lawyer' && span.end > afterLawyerEnd && span.end < end) {
      afterLawyerEnd = span.end;
    }
  }
  if (afterLawyerEnd > offset) {
    const sliced = current.slice(afterLawyerEnd - offset);
    if (COMPANY_SUFFIX_RE.test(sliced)) {
      current = sliced;
      offset = afterLawyerEnd;
    }
  }

  // 2. Lock any whitelisted firm span that terminates at this exact match end OR
  //    is followed solely by a valid law-firm branch suffix (e.g. "上海分所"),
  //    preventing prose trimming from slicing across internal conjunctions (e.g. "和"/"与").
  let lockedStart = Infinity;
  for (const span of overlapping) {
    if (span.kind === 'firm' && span.start >= offset) {
      const tailAfterSpan = current.slice(span.end - offset);
      const endsAtFirmOrBranch =
        span.end === end ||
        (span.end < end && LAW_FIRM_BRANCH_SUFFIX_RE.test(tailAfterSpan));
      if (endsAtFirmOrBranch) {
        lockedStart = Math.min(lockedStart, span.start);
      }
    }
  }

  for (let i = 0; i < 6; i += 1) {
    let trimLen = 0;
    let isExplicitCopula = false;
    const multiMatch = current.match(MULTI_CHAR_CLAUSE_BOUNDARY_RE);
    if (multiMatch && multiMatch[0].length > 0) {
      trimLen = multiMatch[0].length;
      isExplicitCopula = /(?:均系|均为|是一家|是一|系)$/.test(multiMatch[0]);
    } else {
      const guardedMatch = current.match(GUARDED_CONJ_BOUNDARY_RE);
      if (guardedMatch && guardedMatch[0].length > 0) {
        const beforeSingle = guardedMatch[1];
        const isValidSingleBoundary =
          beforeSingle.length === 0 ||
          VALID_SINGLE_CHAR_BEFORE_RE.test(beforeSingle);
        if (isValidSingleBoundary) {
          trimLen = guardedMatch[0].length;
        }
      }
    }
    if (trimLen === 0) break;

    const nextOffset = offset + trimLen;

    // Never slice across a whitelisted span!
    if (nextOffset > lockedStart) {
      if (lockedStart > offset) {
        // Trim cleanly right up to the start of the whitelisted entity (preserving optional region prefix if valid)
        const prefixBeforeWl = current.slice(0, lockedStart - offset);
        if (!ADMIN_REGION_PREFIX_RE.test(prefixBeforeWl)) {
          current = current.slice(lockedStart - offset);
          offset = lockedStart;
        }
      }
      break;
    }

    const candidate = current.slice(trimLen);
    const suffixMatch = candidate.match(COMPANY_SUFFIX_RE);
    if (!suffixMatch) break;
    const bodyLen = candidate.length - suffixMatch[0].length;
    if (bodyLen < 2 && !(bodyLen === 0 && isExplicitCopula) && !/^(?:某|该)/.test(candidate)) {
      break;
    }

    current = candidate;
    offset = nextOffset;
  }

  return { value: current, start: offset, end: offset + current.length };
}

const COURT_SUFFIX_RE =
  /(?:高级人民法院|中级人民法院|基层人民法院|人民法院|金融法院|知识产权法院|互联网法院|海事法院)$/;

const COURT_LEADING_CLAUSE_RE =
  /^(?:.*?(?:有限公司|股份公司|公司|企业|律师事务所|律师|代理人|申请人|被申请人|原告|被告|第三人|委托人|当事人|本案|涉案|该案|项目|案件|纠纷|合同|争议|协议)(?:在|向(?!阳[区县市])|由|被|对|于(?!都[县市])|经|诉至|起诉至)?|.*?(?:请求|要求|申请|诉至|起诉至|提交至|审理于|受理于)|.+?(?:(?<![省市区县])向(?!阳[区县市])|(?<![省市区县])于(?!都[县市])|[在由被对经])|(?:在|向(?!阳[区县市])|于(?!都[县市])|由|被|对|经|及|与))/;

function trimCourtLeadingProse(value, start) {
  let current = value;
  let offset = start;
  for (let i = 0; i < 6; i += 1) {
    const m = current.match(COURT_LEADING_CLAUSE_RE);
    if (!m || m[0].length === 0) break;
    const candidate = current.slice(m[0].length);
    const suffixMatch = candidate.match(COURT_SUFFIX_RE);
    if (!suffixMatch) break;
    const bodyLen = candidate.length - suffixMatch[0].length;
    if (bodyLen < 2 && bodyLen !== 0 && !/^(?:某|该)/.test(candidate)) break;
    current = candidate;
    offset += m[0].length;
  }
  return { value: current, start: offset, end: offset + current.length };
}

const PROJECT_SUFFIX_RE =
  /(?:商业广场|购物中心|国际中心|金融中心|科技园|产业园|数据中心|科创园|商业城|商贸城|科创城|商业街|步行街|天街|大厦|广场|城)$/;

const PROJECT_LEADING_CLAUSE_RE =
  /^(?:.*?(?:律师事务所|律师|代理人|申请人|被申请人|当事人|委托人|原告|被告|双方|各方|甲方|乙方|企业|公司|集团|政府|部门|单位|地方|本案|涉案|不涉及|落地于|位于|涉及|承建|开发|投资|运营|收购|围绕|针对|关于|加快|推动|推进|促进|加强|开展|实施|负责|规划|打造|布局|拓展|覆盖|分居|约定|就)|.*?[年月日](?:在|于)|(?:与|及|在|于|为|由|对|向|或|的))/;

const PROJECT_GENERIC_PREFIX_RE =
  /^(?:某|该|涉案|本案|大型|超大型|综合性|商业|城市|重点|标杆|文旅|现代|核心|区域|知名|国内|一线|二线|新建|既有|高新|产业|科技|金融|国际|不涉及|历史|古代|传统|沿海|内地|周边|多个|各|全|地方|双方|各方|甲方|乙方|丙方|原告|被告|申请人|被申请人|委托人|当事人|企业|公司|集团|协议|合同|约定|签署|签订|发生|开展|推进|推动|加快|促进|加强|进行|实施|负责|规划|打造|完成|达成|业务|覆盖|员工|分居|布局|拓展|延伸)/;

const PROJECT_BARE_CITY_FORBIDDEN_INNER_RE =
  /(?:加快|推动|推进|促进|加强|负责|约定|覆盖|分居|布局|拓展|延伸|开展|实施|规划|打造|地方|部门|政府|企业|公司|甲方|乙方|双方|各方|项目|地块|某|该)/;

function trimProjectLeadingProse(value, start) {
  let current = value;
  let offset = start;
  for (let i = 0; i < 6; i += 1) {
    const m = current.match(PROJECT_LEADING_CLAUSE_RE);
    if (!m || m[0].length === 0) break;
    const candidate = current.slice(m[0].length);
    const suffixMatch = candidate.match(PROJECT_SUFFIX_RE);
    const minBody = suffixMatch && suffixMatch[0] === '城' ? 3 : 2;
    if (!suffixMatch) break;
    if (candidate.length - suffixMatch[0].length < minBody && !PROJECT_GENERIC_PREFIX_RE.test(candidate)) break;
    current = candidate;
    offset += m[0].length;
  }
  return { value: current, start: offset, end: offset + current.length };
}

function deduplicateFindings(findings) {
  // Only deduplicate overlapping spans of the SAME semantic ruleId (or nested timeline rules),
  // so distinct rules within the same category (e.g. SCALE_AMOUNT_RANGE_AND_DEDUCTION vs
  // SCALE_EXACT_RATIO) are both preserved for combination evaluation.
  const sorted = [...findings].sort((a, b) => {
    if (a.start !== b.start) return a.start - b.start;
    return (b.end - b.start) - (a.end - a.start);
  });
  const kept = [];
  for (const item of sorted) {
    const dup = kept.find((k) => {
      const sameBucket =
        k.ruleId === item.ruleId ||
        (k.category === 'timeline_anchor' && item.category === 'timeline_anchor');
      return sameBucket && k.start <= item.start && k.end >= item.end;
    });
    if (!dup) {
      kept.push(item);
    } else if ((SEVERITY_RANK[item.severity] || 0) > (SEVERITY_RANK[dup.severity] || 0)) {
      dup.severity = item.severity;
    }
  }
  return kept;
}

function evaluateCombinations(findings, whitelistSummary, config) {
  const comboMap = new Map((config.combinations || []).map((c) => [c.id, c]));
  const triggered = [];

  const byCategory = new Map();
  const byRule = new Map();
  for (const f of findings) {
    if (!byCategory.has(f.category)) byCategory.set(f.category, []);
    byCategory.get(f.category).push(f);
    if (!byRule.has(f.ruleId)) byRule.set(f.ruleId, []);
    byRule.get(f.ruleId).push(f);
  }

  // 1. Multi-node timeline chain (>= 2 distinct year/month/day anchors across the article)
  const timeFindings = byCategory.get('timeline_anchor') || [];
  const distinctTimeTokens = new Set(
    timeFindings.map((f) => {
      const ymd = f.match.match(/(?:19|20)\d{2}\s*年(?:\s*\d{1,2}\s*月(?:\s*\d{1,2}\s*日)?)?/);
      return ymd ? ymd[0].replace(/\s+/g, '') : f.match;
    })
  );
  if (distinctTimeTokens.size >= 2 && comboMap.has('COMBO_TIMELINE_CHAIN')) {
    const meta = comboMap.get('COMBO_TIMELINE_CHAIN');
    triggered.push({
      ...meta,
      evidence: Array.from(distinctTimeTokens),
      locations: timeFindings.map((f) => `L${f.line}:${f.match}`),
    });
  }

  // 2. Specific arbitration institution + public judicial linkage (preservation/execution/set-aside)
  const arbFindings = byRule.get('FORUM_SPECIFIC_ARBITRATION') || [];
  const linkFindings = byRule.get('FORUM_PUBLIC_COURT_LINK') || [];
  if (arbFindings.length > 0 && linkFindings.length > 0 && comboMap.has('COMBO_FORUM_PROCEDURE_LINK')) {
    const meta = comboMap.get('COMBO_FORUM_PROCEDURE_LINK');
    triggered.push({
      ...meta,
      evidence: [
        ...new Set(arbFindings.map((f) => f.match)),
        ...new Set(linkFindings.map((f) => f.match)),
      ],
      locations: [...arbFindings, ...linkFindings].map((f) => `L${f.line}:${f.match}`),
    });
  }

  // 3. Proprietary mechanism + sector or scale/amount/ratio or forum
  const mechFindings = byCategory.get('proprietary_mechanism') || [];
  const scaleFindings = byCategory.get('scale_and_sector') || [];
  const forumFindings = byCategory.get('forum_procedure') || [];
  if (
    mechFindings.length > 0 &&
    (scaleFindings.length > 0 || forumFindings.length > 0) &&
    comboMap.has('COMBO_MECHANISM_SECTOR_FINGERPRINT')
  ) {
    const meta = comboMap.get('COMBO_MECHANISM_SECTOR_FINGERPRINT');
    const supporting = [...mechFindings, ...scaleFindings.slice(0, 3), ...forumFindings.slice(0, 2)];
    triggered.push({
      ...meta,
      evidence: Array.from(new Set(supporting.map((f) => f.match))),
      locations: supporting.map((f) => `L${f.line}:${f.match}`),
    });
  }

  // 4. Whitelisted lawyer/firm cross-amplification risk
  const hasWhitelistPresent =
    whitelistSummary.matchedLawyers.length > 0 || whitelistSummary.matchedFirms.length > 0;
  const highEntropyCategories = new Set();
  for (const cat of ['explicit_identifier', 'timeline_anchor', 'proprietary_mechanism', 'forum_procedure']) {
    if ((byCategory.get(cat) || []).length > 0) {
      highEntropyCategories.add(cat);
    }
  }
  if ((byRule.get('SCALE_EXACT_AMOUNT') || []).length > 0) {
    highEntropyCategories.add('exact_amount');
  }
  if ((byRule.get('SCALE_EXACT_RATIO') || []).length > 0) {
    highEntropyCategories.add('exact_ratio');
  }

  if (
    hasWhitelistPresent &&
    highEntropyCategories.size >= 2 &&
    comboMap.has('COMBO_WHITELIST_CROSS_AMPLIFY')
  ) {
    const meta = comboMap.get('COMBO_WHITELIST_CROSS_AMPLIFY');
    triggered.push({
      ...meta,
      evidence: [
        ...whitelistSummary.matchedLawyers.map((x) => `白名单律师:${x}`),
        ...whitelistSummary.matchedFirms.map((x) => `白名单律所:${x}`),
        ...Array.from(highEntropyCategories).map((x) => `残留高熵类:${x}`),
      ],
      locations: [],
    });
  }

  // 5. Exact amount/scale + exact ratio combination
  const amountFindings = [
    ...(byRule.get('SCALE_EXACT_AMOUNT') || []),
    ...(byRule.get('SCALE_AMOUNT_RANGE_AND_DEDUCTION') || []),
  ];
  const ratioFindings = byRule.get('SCALE_EXACT_RATIO') || [];
  if (
    amountFindings.length > 0 &&
    ratioFindings.length > 0 &&
    comboMap.has('COMBO_SCALE_RATIO_IDENTITY')
  ) {
    const meta = comboMap.get('COMBO_SCALE_RATIO_IDENTITY');
    const combined = [amountFindings[0], ratioFindings[0]];
    triggered.push({
      ...meta,
      evidence: combined.map((f) => f.match),
      locations: combined.map((f) => `L${f.line}:${f.match}`),
    });
  }

  // 6. Sector + scale/ratio + time triad
  const sectorFindings = byRule.get('SCALE_SECTOR_COMBO') || [];
  const scaleOrRatioFindings = [...amountFindings, ...ratioFindings];
  if (
    sectorFindings.length > 0 &&
    scaleOrRatioFindings.length > 0 &&
    timeFindings.length > 0 &&
    comboMap.has('COMBO_SECTOR_SCALE_TIME')
  ) {
    const meta = comboMap.get('COMBO_SECTOR_SCALE_TIME');
    const combined = [sectorFindings[0], scaleOrRatioFindings[0], timeFindings[0]];
    triggered.push({
      ...meta,
      evidence: combined.map((f) => f.match),
      locations: combined.map((f) => `L${f.line}:${f.match}`),
    });
  }

  return triggered;
}

function computeRiskScore(findings, combinations) {
  let score = 0;
  const categoryCap = new Map();
  for (const f of findings) {
    const w = SEVERITY_WEIGHT[f.severity] || 5;
    const prev = categoryCap.get(f.category) || 0;
    const cap = f.category === 'explicit_identifier' ? 50 : 30;
    const delta = Math.max(0, Math.min(w, cap - prev));
    score += delta;
    categoryCap.set(f.category, prev + delta);
  }
  for (const c of combinations) {
    score += COMBO_WEIGHT[c.severity] || 14;
  }
  score = Math.min(100, score);

  let level = 'low';
  let levelLabel = '低风险（基本具备抗倒推基础）';
  const highExplicit = findings.some((f) => f.category === 'explicit_identifier');
  const highComboCount = combinations.filter((c) => c.severity === 'high').length;
  if (score >= 60 || highExplicit || highComboCount >= 2) {
    level = 'high';
    levelLabel = '高风险（极易被 AI 交叉倒推出当事人或所属集团）';
  } else if (score >= 25 || combinations.length >= 1) {
    level = 'medium';
    levelLabel = '中风险（存在特征锚点，建议进一步泛化并复测）';
  }
  return { score, level, levelLabel };
}

export function scanArticle(text, options = {}) {
  const inputText = String(text ?? '');
  const config = options.config || loadFingerprintConfig(options.configPath);
  const keepLawyers = normalizeList(options.keepLawyers);
  const keepFirms = normalizeList(options.keepFirms);

  const lineStarts = buildLineIndex(inputText);
  const lawyerSpanInfo = findWhitelistSpans(inputText, keepLawyers, 'lawyer');
  const firmSpanInfo = findWhitelistSpans(inputText, keepFirms, 'firm');
  const whitelistSpans = [...lawyerSpanInfo.spans, ...firmSpanInfo.spans];

  const protectedMatches = [];
  const rawFindings = [];

  for (const rule of config.rules || []) {
    const flags = rule.flags && rule.flags.includes('g') ? rule.flags : `${rule.flags || ''}g`;
    const regex = new RegExp(rule.pattern, flags);
    const ignoreGenericRe = rule.ignoreGenericPrefix ? new RegExp(rule.ignoreGenericPrefix) : null;
    let match;
    while ((match = regex.exec(inputText)) !== null) {
      let value = match[0];
      if (!value) {
        regex.lastIndex += 1;
        continue;
      }
      let start = match.index;
      let end = start + value.length;

      // First check if raw match is already a locked whitelist entity before trimming
      if (rule.category === 'explicit_identifier') {
        const preProtected = isProtectedByWhitelist(start, end, value, whitelistSpans);
        if (preProtected) {
          const pos = offsetToLineCol(lineStarts, start);
          protectedMatches.push({
            kind: preProtected.kind,
            term: preProtected.term,
            matchedText: value,
            line: pos.line,
            column: pos.column,
          });
          continue;
        }
      }

      if (rule.trimLeadingClause) {
        const trimmed = trimCompanyLeadingProse(value, start, whitelistSpans);
        value = trimmed.value;
        start = trimmed.start;
        end = trimmed.end;
      }

      if (rule.trimLeadingCourtClause) {
        const trimmed = trimCourtLeadingProse(value, start);
        value = trimmed.value;
        start = trimmed.start;
        end = trimmed.end;
        const courtSuffix = value.match(COURT_SUFFIX_RE);
        if (!courtSuffix || value.length - courtSuffix[0].length < 2) {
          continue;
        }
      }

      if (rule.trimLeadingProjectClause) {
        const trimmed = trimProjectLeadingProse(value, start);
        value = trimmed.value;
        start = trimmed.start;
        end = trimmed.end;
        const suffixMatch = value.match(PROJECT_SUFFIX_RE);
        const minBody = suffixMatch && suffixMatch[0] === '城' ? 3 : 2;
        if (!suffixMatch || value.length - suffixMatch[0].length < minBody) {
          regex.lastIndex = match.index + 1;
          continue;
        }
        if (
          PROJECT_GENERIC_PREFIX_RE.test(value) ||
          value.includes('某') ||
          (suffixMatch[0] === '城' && PROJECT_BARE_CITY_FORBIDDEN_INNER_RE.test(value))
        ) {
          regex.lastIndex = match.index + 1;
          continue;
        }
      }

      if (rule.minBodyBeforeSuffix) {
        const suffixMatch = value.match(COMPANY_SUFFIX_RE);
        if (!suffixMatch || value.length - suffixMatch[0].length < rule.minBodyBeforeSuffix) {
          continue;
        }
        if (GENERIC_COMPANY_ONLY_RE.test(value)) {
          continue;
        }
      }

      if (rule.validatePersonRoleName) {
        const personVal = value.replace(PERSON_ROLE_PREFIX_RE, '').trim();
        if (!personVal) {
          continue;
        }
        if (!PERSON_PLACEHOLDER_RE.test(personVal) && GENERIC_PERSON_ROLE_VALUE_RE.test(personVal)) {
          continue;
        }
      }

      if (ignoreGenericRe && ignoreGenericRe.test(value)) {
        continue;
      }
      if (rule.filterLawFirmHonorContext && isLawFirmHonorTitle(value, inputText, start, end)) {
        continue;
      }
      if (rule.filterArbitrationBioContext && isArbitrationBioRoleContext(inputText, start, end)) {
        continue;
      }
      if (rule.id === 'EXP_PII_CONTACT' && !isLikelyIdCard(value)) {
        continue;
      }

      // Check whitelist protection again after safe trimming
      if (rule.category === 'explicit_identifier') {
        const protectedBy = isProtectedByWhitelist(start, end, value, whitelistSpans);
        if (protectedBy) {
          const pos = offsetToLineCol(lineStarts, start);
          protectedMatches.push({
            kind: protectedBy.kind,
            term: protectedBy.term,
            matchedText: value,
            line: pos.line,
            column: pos.column,
          });
          continue;
        }
      }

      const pos = offsetToLineCol(lineStarts, start);
      rawFindings.push({
        ruleId: rule.id,
        category: rule.category,
        severity: rule.severity,
        label: rule.label,
        match: value,
        start,
        end,
        line: pos.line,
        column: pos.column,
        snippet: getSnippet(inputText, start, end),
        suggestion: rule.suggestion,
      });
    }
  }

  const structuralEntitySpans = rawFindings.filter(
    (f) =>
      f.ruleId === 'FORUM_SPECIFIC_COURT' ||
      f.ruleId === 'FORUM_SPECIFIC_ARBITRATION' ||
      f.ruleId === 'EXP_COMPANY_ENTITY' ||
      f.ruleId === 'EXP_PROJECT_NAME'
  );
  const filteredRawFindings = rawFindings.filter((f) => {
    if (f.ruleId !== 'EXP_PERSON_ROLE_NAME' || /[:：]/.test(f.match)) {
      return true;
    }
    const personVal = f.match.replace(PERSON_ROLE_PREFIX_RE, '').trim();
    if (PERSON_PLACEHOLDER_RE.test(personVal)) {
      return true;
    }
    const valStart = f.end - personVal.length;
    const overlapsEntity = structuralEntitySpans.some(
      (span) => valStart < span.end && f.end > span.start
    );
    return !overlapsEntity;
  });

  const findings = deduplicateFindings(filteredRawFindings);

  const missingLawyers = keepLawyers.filter((l) => !lawyerSpanInfo.foundTerms.includes(l));
  const missingFirms = keepFirms.filter((f) => !firmSpanInfo.foundTerms.includes(f));
  const totalDeclared = keepLawyers.length + keepFirms.length;
  const totalMatched = lawyerSpanInfo.foundTerms.length + firmSpanInfo.foundTerms.length;

  const whitelistSummary = {
    declaredLawyers: keepLawyers,
    declaredFirms: keepFirms,
    matchedLawyers: lawyerSpanInfo.foundTerms,
    matchedFirms: firmSpanInfo.foundTerms,
    missingLawyers,
    missingFirms,
    retentionRate: totalDeclared > 0 ? Number((totalMatched / totalDeclared).toFixed(4)) : null,
    protectedMatches,
  };

  const combinations = evaluateCombinations(findings, whitelistSummary, config);
  const risk = computeRiskScore(findings, combinations);

  const categoryCounts = {};
  for (const cat of config.categories || []) {
    categoryCounts[cat.id] = 0;
  }
  for (const f of findings) {
    categoryCounts[f.category] = (categoryCounts[f.category] || 0) + 1;
  }

  return {
    schemaVersion: config.schemaVersion,
    stats: {
      charCount: inputText.length,
      lineCount: lineStarts.length,
      findingCount: findings.length,
      highFindingCount: findings.filter((f) => f.severity === 'high').length,
      combinationCount: combinations.length,
      highCombinationCount: combinations.filter((c) => c.severity === 'high').length,
      categoryCounts,
    },
    risk,
    whitelist: whitelistSummary,
    combinations,
    findings,
    disclaimer:
      '本扫描仅对文本中可规则化的显性标识与高熵准标识符进行本地静态检测，不读取图片像素/EXIF，也不构成法定保密义务的绝对担保。',
  };
}

export function compareScans(beforeReport, afterReport) {
  const beforeHighCombos = beforeReport.stats.highCombinationCount;
  const afterHighCombos = afterReport.stats.highCombinationCount;
  // When baseline has 0 combinations, reduction rate is not applicable (null) instead of a misleading 100%.
  const highComboReductionRate =
    beforeHighCombos > 0
      ? Number(((beforeHighCombos - afterHighCombos) / beforeHighCombos).toFixed(4))
      : null;

  const beforeTotalCombos = beforeReport.stats.combinationCount;
  const afterTotalCombos = afterReport.stats.combinationCount;
  const totalComboReductionRate =
    beforeTotalCombos > 0
      ? Number(((beforeTotalCombos - afterTotalCombos) / beforeTotalCombos).toFixed(4))
      : null;

  return {
    beforeScore: beforeReport.risk.score,
    afterScore: afterReport.risk.score,
    scoreDelta: afterReport.risk.score - beforeReport.risk.score,
    beforeHighCombinations: beforeHighCombos,
    afterHighCombinations: afterHighCombos,
    highComboDelta: afterHighCombos - beforeHighCombos,
    highComboReductionRate,
    beforeTotalCombinations: beforeTotalCombos,
    afterTotalCombinations: afterTotalCombos,
    totalComboDelta: afterTotalCombos - beforeTotalCombos,
    totalComboReductionRate,
    beforeFindings: beforeReport.stats.findingCount,
    afterFindings: afterReport.stats.findingCount,
    afterWhitelistRetentionRate: afterReport.whitelist.retentionRate,
    afterMissingWhitelist: [
      ...afterReport.whitelist.missingLawyers,
      ...afterReport.whitelist.missingFirms,
    ],
  };
}

function formatReductionCell(rate, delta) {
  if (rate === null) {
    if (delta > 0) return `无基线，不适用（新增 +${delta} 项）`;
    return '无基线，不适用';
  }
  return `消减 **${Math.round(rate * 100)}%**`;
}

export function formatMarkdownReport(report, comparison = null) {
  const lines = [];
  lines.push('# 律所宣传文稿「抗 AI 倒推」静态指纹扫描报告');
  lines.push('');
  lines.push(`- **综合风险评级**：**${report.risk.levelLabel}**（风险分值：\`${report.risk.score}/100\`）`);
  lines.push(
    `- **命中统计**：单项线索 \`${report.stats.findingCount}\` 处（高危 \`${report.stats.highFindingCount}\` 处），跨句组合风险 \`${report.stats.combinationCount}\` 项（高危 \`${report.stats.highCombinationCount}\` 项）`
  );
  lines.push(`- **文稿规模**：\`${report.stats.charCount}\` 字符 / \`${report.stats.lineCount}\` 行`);

  if (
    report.whitelist.declaredLawyers.length > 0 ||
    report.whitelist.declaredFirms.length > 0
  ) {
    const pct =
      report.whitelist.retentionRate === null
        ? 'N/A'
        : `${Math.round(report.whitelist.retentionRate * 100)}%`;
    lines.push(
      `- **白名单保护状态**：已保留律师 \`${report.whitelist.matchedLawyers.join('、') || '无'}\`，已保留律所 \`${report.whitelist.matchedFirms.join('、') || '无'}\`（保留率 **${pct}**）`
    );
    if (report.whitelist.missingLawyers.length || report.whitelist.missingFirms.length) {
      lines.push(
        `- **白名单缺失提醒**：以下声明的署名未在正文出现：\`${[
          ...report.whitelist.missingLawyers,
          ...report.whitelist.missingFirms,
        ].join('、')}\``
      );
    }
  }

  if (comparison) {
    lines.push('');
    lines.push('## 一、改写前后量化对照');
    lines.push('');
    lines.push('| 指标 | 改写前 | 改写后 | 变化 / 消减率 |');
    lines.push('| :--- | :---: | :---: | :---: |');
    lines.push(
      `| 综合风险分值 | ${comparison.beforeScore} | ${comparison.afterScore} | ${comparison.scoreDelta} |`
    );
    lines.push(
      `| 高危组合风险数 | ${comparison.beforeHighCombinations} | ${comparison.afterHighCombinations} | ${formatReductionCell(comparison.highComboReductionRate, comparison.highComboDelta)} |`
    );
    lines.push(
      `| 全部组合风险数 | ${comparison.beforeTotalCombinations} | ${comparison.afterTotalCombinations} | ${formatReductionCell(comparison.totalComboReductionRate, comparison.totalComboDelta)} |`
    );
    lines.push(
      `| 单项风险线索数 | ${comparison.beforeFindings} | ${comparison.afterFindings} | ${comparison.afterFindings - comparison.beforeFindings} |`
    );
    if (comparison.afterWhitelistRetentionRate !== null) {
      lines.push(
        `| 改写后白名单保留率 | — | **${Math.round(comparison.afterWhitelistRetentionRate * 100)}%** | 缺失：${comparison.afterMissingWhitelist.join('、') || '无'} |`
      );
    }
  }

  lines.push('');
  lines.push('## 二、跨句组合倒推风险（重点排查）');
  lines.push('');
  if (report.combinations.length === 0) {
    lines.push('> 未检出已知的高危跨句组合指纹。');
  } else {
    for (const c of report.combinations) {
      lines.push(`### [${c.severity.toUpperCase()}] ${c.title} (\`${c.id}\`)`);
      lines.push(`- **风险机理**：${c.description}`);
      lines.push(`- **组合依据**：\`${c.evidence.join(' + ')}\``);
      if (c.locations && c.locations.length > 0) {
        lines.push(`- **定位线索**：${c.locations.join('；')}`);
      }
      lines.push(`- **改写建议**：${c.advice}`);
      lines.push('');
    }
  }

  lines.push('## 三、单项命中明细');
  lines.push('');
  if (report.findings.length === 0) {
    lines.push('> 未检出单项高熵指纹或显性标识。');
  } else {
    lines.push('| 行号 | 级别 | 类别 | 命中文本 | 上下文摘录 | 建议处理 |');
    lines.push('| :---: | :---: | :--- | :--- | :--- | :--- |');
    for (const f of report.findings) {
      const esc = (v) => String(v).replace(/\|/g, '\\|');
      lines.push(
        `| L${f.line} | ${f.severity.toUpperCase()} | ${esc(f.label)} | \`${esc(f.match)}\` | ${esc(f.snippet)} | ${esc(f.suggestion)} |`
      );
    }
  }

  lines.push('');
  lines.push('---');
  lines.push(`> **边界声明**：${report.disclaimer}`);
  lines.push('');
  return lines.join('\n');
}

function normalizePathForCompare(p) {
  const abs = path.resolve(p);
  return process.platform === 'win32' ? abs.toLowerCase() : abs;
}

function isSamePhysicalFile(pathA, pathB) {
  if (!pathA || !pathB) return false;
  if (normalizePathForCompare(pathA) === normalizePathForCompare(pathB)) {
    return true;
  }
  try {
    const realA = fs.realpathSync(pathA);
    const realB = fs.realpathSync(pathB);
    if (normalizePathForCompare(realA) === normalizePathForCompare(realB)) {
      return true;
    }
    const statA = fs.statSync(realA, { bigint: true });
    const statB = fs.statSync(realB, { bigint: true });
    if (statA.dev === statB.dev && statA.ino === statB.ino && statA.ino !== 0n) {
      return true;
    }
  } catch {
    // Target does not exist yet or cannot be resolved — compare normalized parent + basename
    try {
      const parentA = fs.realpathSync(path.dirname(path.resolve(pathA)));
      const parentB = fs.realpathSync(path.dirname(path.resolve(pathB)));
      const normA = normalizePathForCompare(path.join(parentA, path.basename(pathA)));
      const normB = normalizePathForCompare(path.join(parentB, path.basename(pathB)));
      if (normA === normB) return true;
    } catch {
      return false;
    }
  }
  return false;
}

export function writeReportSafely(outputPath, content, protectedInputPaths = [], allowOverwrite = false) {
  for (const inp of protectedInputPaths) {
    if (inp && isSamePhysicalFile(outputPath, inp)) {
      throw new Error('为保护原稿与对照稿安全，--output 不得指向输入或对照文件（含大小写别名、符号链接及硬链接）。');
    }
  }
  if (!allowOverwrite && fs.existsSync(outputPath)) {
    throw new Error(`输出文件已存在，默认采用排他新建模式以防误覆盖：${outputPath}（如需覆盖非输入文件请显式传入 --overwrite）。`);
  }
  fs.writeFileSync(outputPath, content, {
    encoding: 'utf8',
    flag: allowOverwrite ? 'w' : 'wx',
  });
}

function parseArgs(argv) {
  const opts = {
    input: null,
    compare: null,
    keepLawyers: [],
    keepFirms: [],
    format: 'md',
    output: null,
    overwrite: false,
    configPath: DEFAULT_RULES_PATH,
    help: false,
  };
  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i];
    if (arg === '-h' || arg === '--help') {
      opts.help = true;
    } else if (arg === '--input' || arg === '-i') {
      opts.input = argv[++i];
    } else if (arg === '--compare') {
      opts.compare = argv[++i];
    } else if (arg === '--keep-lawyers') {
      opts.keepLawyers.push(argv[++i]);
    } else if (arg === '--keep-firms') {
      opts.keepFirms.push(argv[++i]);
    } else if (arg === '--format' || arg === '-f') {
      opts.format = (argv[++i] || 'md').toLowerCase();
    } else if (arg === '--output' || arg === '-o') {
      opts.output = argv[++i];
    } else if (arg === '--overwrite') {
      opts.overwrite = true;
    } else if (arg === '--config') {
      opts.configPath = argv[++i];
    } else if (!arg.startsWith('-') && !opts.input) {
      opts.input = arg;
    } else {
      throw new Error(`未知参数: ${arg}`);
    }
  }
  return opts;
}

function printHelp() {
  console.log(`legal-pr-anonymizer 静态指纹扫描器 (零外部依赖)

用法:
  node scripts/scan.mjs --input <待检文稿.md> [选项]

选项:
  -i, --input <path>        待检测文稿路径（只读，不修改原文件）
      --compare <path>      可选：改写后文稿路径，用于输出改写前后量化消减对照
      --keep-lawyers <str>  白名单经办/主办律师姓名（逗号分隔，可多次传入）
      --keep-firms <str>    白名单律所名称（逗号分隔，可多次传入）
  -f, --format <md|json>    输出格式，默认 md
  -o, --output <path>       可选：将报告写入指定新文件（默认排他新建，绝不覆盖原稿与对照稿）
      --overwrite           可选：允许覆盖已存在的非输入/非对照输出文件
      --config <path>       可选：自定义指纹规则 JSON 路径
  -h, --help                显示帮助信息`);
}

function runCli() {
  const opts = parseArgs(process.argv.slice(2));
  if (opts.help || !opts.input) {
    printHelp();
    process.exit(opts.help ? 0 : 1);
  }
  if (!['md', 'json'].includes(opts.format)) {
    throw new Error(`不支持的输出格式: ${opts.format}，仅支持 md 或 json`);
  }

  const inputText = fs.readFileSync(opts.input, 'utf8');
  const baseReport = scanArticle(inputText, {
    keepLawyers: opts.keepLawyers,
    keepFirms: opts.keepFirms,
    configPath: opts.configPath,
  });

  let finalPayload;
  if (opts.compare) {
    const compareText = fs.readFileSync(opts.compare, 'utf8');
    const afterReport = scanArticle(compareText, {
      keepLawyers: opts.keepLawyers,
      keepFirms: opts.keepFirms,
      configPath: opts.configPath,
    });
    const comparison = compareScans(baseReport, afterReport);
    if (opts.format === 'json') {
      finalPayload = JSON.stringify(
        {
          mode: 'compare',
          before: baseReport,
          after: afterReport,
          comparison,
        },
        null,
        2
      );
    } else {
      finalPayload = formatMarkdownReport(afterReport, comparison);
    }
  } else if (opts.format === 'json') {
    finalPayload = JSON.stringify(baseReport, null, 2);
  } else {
    finalPayload = formatMarkdownReport(baseReport);
  }

  if (opts.output) {
    writeReportSafely(opts.output, finalPayload, [opts.input, opts.compare], opts.overwrite);
  } else {
    process.stdout.write(`${finalPayload}\n`);
  }
}

const isMain = process.argv[1] && path.resolve(process.argv[1]) === __filename;
if (isMain) {
  try {
    runCli();
  } catch (err) {
    console.error(`[legal-pr-anonymizer] 错误: ${err.message}`);
    process.exit(1);
  }
}
