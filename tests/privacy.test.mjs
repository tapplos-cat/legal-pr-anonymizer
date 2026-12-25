import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const ROOT = path.resolve(__dirname, '..');

const TEXT_EXTENSIONS = new Set([
  '.md',
  '.mjs',
  '.js',
  '.json',
  '.txt',
  '.yml',
  '.yaml',
]);

/**
 * 经人工核准的本仓库唯一允许出现的虚构示例实体白名单。
 * 全仓库全部文件（包含 tests/ 与本门禁文件自身）使用统一默认规则检查，绝不豁免任何目录。
 */
const APPROVED_FICTIONAL_FIRMS = new Set([
  '上海市甲乙丙丁律师事务所',
  '上海市甲乙丙丁律师事务所上海分所',
  '明和远景律师事务所',
  '明和远景律师事务所上海分所',
  '北京市明和远景律师事务所',
]);

const APPROVED_FICTIONAL_LAWYERS = new Set([
  '陈晓峰',
  '陈小峰',
]);

const APPROVED_FICTIONAL_DEMO_PERSONS = new Set([
  '沈墨言',
  '顾明轩',
  '李明',
  '陈志和',
  '于明轩',
  '向明轩',
  '和明轩',
  '于某',
  '向某',
  '顾某',
  '王某',
]);

const APPROVED_FICTIONAL_COMPANIES = new Set([
  '星海精密制造有限公司',
  '星海精密制造有限公司上海分公司',
  '星海有限公司',
  '宏景股权投资有限公司',
  '宏景股权投资合伙企业',
  '宏景股权投资合伙企业（有限合伙）',
  '星河银行',
  '星河银行股份有限公司',
  '星河银行有限责任公司',
  '星河银行股份有限公司上海分行',
  '星河银行上海分行',
  '星河银行和平支行',
  '星河银行呼和浩特分行',
  '星河银行和平路营业部',
  '星海银行上海分行',
]);

const GENERIC_LAWYER_PHRASE_RE =
  /^(?:主办|经办|代理|执业|专业|资深|合伙人|本所|团队|外部|同行|知名|年轻|出庭|该|某|一名|多位|各位|每位|白名单|涉案)$/;

const GENERIC_PERSON_VALUE_RE =
  /^(?:某|该|涉案|相关|自然人|申请人|被申请人|原告|被告|投资方|标的公司|许可方|被许可方|总承包方|发包方|制造企业|科技企业|国企|央企|民企|未知|待定|示例|测试|空|无)/;

const GENERIC_ORG_PREFIX_RE =
  /^(?:某|该|涉案|相关|前述|上述|一家|大型|知名|国内|境外|地方|国企|央企|民营|头部|综合性|合伙制|专业|精品|有限|股份|集团|责任|投资|置业|科技|建设|开发|控股|商业|国有|股份制|政策性|外资|开户|托管|贷款|监管|合作|承兑|付款|收款|发卡|代理|多家|各家|主要|本地|当地|目标|融资|授信|债权|人民|中央|普通|特殊普通|并列|非白名单|白名单|具体|具名|泛称|单一|某家|一家大型|标准|模拟|未批准|虚构)/;

const PUBLIC_LAW_FIRM_HONOR_EXACT_SET = new Set([
  '全国优秀律师事务所',
  '省市级优秀律师事务所',
  '省级优秀律师事务所',
  '市级优秀律师事务所',
  '北京市优秀律师事务所',
  '上海市十佳律师事务所',
  '年度国际仲裁律师事务所',
]);

const GENERIC_SUFFIX_ONLY_RE =
  /^(?:股权投资|产业投资|创业投资|私募股权|投资管理|资产管理|基金管理|信托|银行|房地产开发|地产开发|商业管理|工程局|建工集团|建筑工程|精密制造|生物医药|医疗科技|信息技术|新能源|科技|投资|置业|建设|开发|控股|有限|股份|集团|责任|普通|特殊普通)?(?:(?:股份|集团|责任)?有限公司|合伙企业(?:（有限合伙）|\(有限合伙\))?|分公司|支公司|银行(?:[\u4e00-\u9fa5]{1,6}(?:分行|支行|营业部))?)$/;

const MULTI_CHAR_TRIM_RE =
  /^.*?(?:未配置白名单时应识别|告警必须精确命中|连续多年获得|多次获得|曾荣获|屡获|连获|曾获|获授|获颁|获选|评获|获得者|获奖者|获得|获评|荣获|开户行为|开户行|设立|成立|组建|包括|包含|覆盖|泛称|涉及|代理人|代理|代表|委托人|委托|申请人|被申请人|原告|被告|第三人|合伙人|主办律师|经办律师|律师(?!事务所)|本案中|本案|就其与|及其与|与其|关于|针对|请求|要求|起诉|上诉|反诉|主张|支付|偿还|返还|赔偿|签署|签订|通过|经过|是一家|是一|均系|均为|若|系|由|被|对|与|及|诉|就|且|在|经|自|从|于|将|把|给|含|[（(])/;

const GUARDED_TRIM_RE = /^(.*?)(和|为|向)/;

const VALID_PRIVACY_SINGLE_BEFORE_RE =
  /^(?:其|我|你|他|她|它|本人|双方|各方|甲方|乙方|丙方|该|某|此后|随后|其后|之后|此前|早前|进而|依法|正式|已|亦|另|仅)$|(?:公司|企业|银行|分行|支行|营业部|律所|事务所|申请人|被申请人|原告|被告|第三人|委托人|当事人|代理人|实控人|法定代表人|律师|合伙人|主任|团队)$/;

function cleanEntityCandidate(raw) {
  // Never blindly approve by endsWith suffix (which would falsely pass unknown entities
  // sharing an approved suffix). Only strip explicit verifiable prose/clause prefixes.
  let current = raw.replace(/^[（(]+/, '');
  for (let i = 0; i < 6; i += 1) {
    if (APPROVED_FICTIONAL_FIRMS.has(current) || APPROVED_FICTIONAL_COMPANIES.has(current)) {
      return current;
    }
    let trimLen = 0;
    const multiMatch = current.match(MULTI_CHAR_TRIM_RE);
    if (multiMatch && multiMatch[0].length > 0) {
      trimLen = multiMatch[0].length;
    } else {
      const guardedMatch = current.match(GUARDED_TRIM_RE);
      if (guardedMatch && guardedMatch[0].length > 0) {
        const beforeSingle = guardedMatch[1];
        if (
          beforeSingle.length === 0 ||
          VALID_PRIVACY_SINGLE_BEFORE_RE.test(beforeSingle)
        ) {
          trimLen = guardedMatch[0].length;
        }
      }
    }
    if (trimLen === 0) break;
    const next = current.slice(trimLen);
    const minNextLen = /(?:银行|分行|支行|营业部)$/.test(next) ? 3 : 5;
    if (
      next.length < minNextLen &&
      !GENERIC_SUFFIX_ONLY_RE.test(next) &&
      !GENERIC_ORG_PREFIX_RE.test(next) &&
      !APPROVED_FICTIONAL_COMPANIES.has(next)
    ) {
      break;
    }
    current = next;
  }
  return current;
}

/**
 * 统一隐私与清洁度门禁（默认对全仓所有文件——含 tests/ 目录与本文件自身——执行全部规则，无目录豁免）。
 * 可通过 options.extraPatterns 注入仓外私有敏感词正则（避免将敏感词写入公开仓库）。
 */
export function auditTextCleanliness(content, relPath, options = {}) {
  const violations = [];
  const normalizedRel = relPath.replace(/\\/g, '/');

  // 1. 本地绝对路径与凭据检测
  const pathAndSecretRules = [
    {
      id: 'LOCAL_WIN_USER_PATH',
      regex: /[A-Za-z]:\\Users\\[^\s"'`<>|]+/g,
      message: '发现 Windows 用户本地绝对路径残留',
    },
    {
      id: 'LOCAL_CLOUD_DRIVE_PATH',
      regex: new RegExp(
        '[A-Za-z]:\\\\(?:' + ['我的云端', '硬盘'].join('') + '|Nutstore|OneDrive)[^\\s"\'`<>|]*',
        'g'
      ),
      message: '发现个人网盘绝对路径残留',
    },
    {
      id: 'LOCAL_MAC_USER_PATH',
      regex: /\/Users\/[A-Za-z0-9._-]+\//g,
      message: '发现 macOS 用户本地绝对路径残留',
    },
    {
      id: 'FILE_URI_LEAK',
      regex: /file:\/\/\/[A-Za-z]:\//gi,
      message: '发现本地 file:/// 绝对路径链接残留',
    },
    {
      id: 'SECRET_TOKEN_LEAK',
      regex: /\b(?:sk-[A-Za-z0-9]{20,}|ghp_[A-Za-z0-9]{20,}|AIza[0-9A-Za-z_-]{20,})\b|https:\/\/open\.feishu\.cn\/open-apis\/bot\/v2\/hook\/[A-Za-z0-9-]+/g,
      message: '发现疑似真实 API Key 或 Webhook 凭据',
    },
    {
      id: 'WECHAT_ARTICLE_OR_ID_LEAK',
      regex: new RegExp('https?:\\/\\/mp\\.wei' + 'xin\\.qq\\.com\\/s\\/[A-Za-z0-9_-]+|\\bwx' + 'id_[A-Za-z0-9_-]{6,}\\b', 'gi'),
      message: '仓库文件中禁止残留真实公众号文章链接或微信内部账号标识',
    },
  ];

  for (const rule of pathAndSecretRules) {
    const matches = content.match(rule.regex);
    if (matches && matches.length > 0) {
      violations.push({
        file: normalizedRel,
        ruleId: rule.id,
        message: rule.message,
        samples: matches.slice(0, 3),
      });
    }
  }

  // 2. 全仓未知具名实体、律师姓名、无“律师”后缀身份字段与具体案号检测（不豁免 tests/）
  // 2a. 具名律所、企业、合伙企业、银行网点与分支机构全称
  const orgSpans = [];
  const orgRe =
    /(?:(?!的)[\u4e00-\u9fa5（()）]){2,28}?(?:(?:有限责任公司|股份有限公司|集团有限公司|股权投资有限公司|投资管理有限公司|资产管理有限公司|基金管理有限公司|信托有限公司|投资有限公司|置业有限公司|房地产开发有限公司|地产开发有限公司|商业管理有限公司|工程局有限公司|建工集团有限公司|建筑工程有限公司|精密制造有限公司|生物医药有限公司|医疗科技有限公司|信息技术有限公司|新能源有限公司|科技有限公司|建设有限公司|开发有限公司|控股有限公司|有限公司)(?:(?:(?![与及或的在向由被对就、，。；]|银行|公司)[\u4e00-\u9fa5]){1,8}(?:分公司|支公司|分行|支行|营业部))?|有限合伙企业|合伙企业(?:（有限合伙）|\(有限合伙\))?|银行(?!有限责任公司|(?:股份|集团|责任)?有限公司)(?:(?:(?![与及或的在向由被对就、，。；]|银行|公司)[\u4e00-\u9fa5]){1,8}(?:分行|支行|营业部))?|律师事务所(?!(?:(?!(?:代理|代表|起诉|委托|参与|分所|[与和及为向对就由被在的等]))[\u4e00-\u9fa5]){0,8}(?:有限责任公司|股份有限公司|集团有限公司|有限公司|合伙企业|分公司|支公司))(?:(?:(?![与及或的在向由被对就、，。；]|律所|事务所|公司)[\u4e00-\u9fa5]){1,6}分所)?|分公司|支公司)/g;
  let m;
  while ((m = orgRe.exec(content)) !== null) {
    const rawMatch = m[0];
    const candidate = cleanEntityCandidate(rawMatch);
    const trimmedOffset = rawMatch.lastIndexOf(candidate);
    const trimmedStart = trimmedOffset >= 0 ? m.index + trimmedOffset : m.index;
    const trimmedEnd = trimmedStart + candidate.length;
    if (GENERIC_ORG_PREFIX_RE.test(candidate)) continue;
    if (PUBLIC_LAW_FIRM_HONOR_EXACT_SET.has(candidate)) continue;
    if (GENERIC_SUFFIX_ONLY_RE.test(candidate)) continue;
    orgSpans.push({ start: trimmedStart, end: trimmedEnd });
    if (APPROVED_FICTIONAL_FIRMS.has(candidate) || APPROVED_FICTIONAL_COMPANIES.has(candidate)) {
      continue;
    }
    violations.push({
      file: normalizedRel,
      ruleId: candidate.endsWith('律师事务所') ? 'UNAPPROVED_LAW_FIRM' : 'UNAPPROVED_COMPANY_ENTITY',
      message: `发现未经核准的具名机构/企业：${candidate}`,
      samples: [candidate],
    });
  }

  // 收集裁剪后的真实法院/仲裁机构区间（排除仅含法院通称、泛称法院与前置姓名/谓语），仅拦截“申请人向呼和浩特市中级人民法院”等介词+地名误切
  const forumSpans = [];
  const forumSuffixRe =
    /(?:高级人民法院|中级人民法院|基层人民法院|人民法院|金融法院|知识产权法院|互联网法院|海事法院|仲裁委员会|仲裁院)$/;
  const forumLeadTrimRe =
    /^(?:.*?(?:有限公司|股份公司|公司|企业|律师事务所|律师|代理人|申请人|被申请人|原告|被告|第三人|委托人|当事人|请求|要求|申请|诉至|起诉至|提交至|审理于|受理于)(?:在|向(?!阳[区县市])|由|被|对|于(?!都[县市])|经)?|.+?(?:(?<![省市区县])向(?!阳[区县市])|(?<![省市区县])于(?!都[县市])|[在由被对经])|(?:在|向(?!阳[区县市])|于(?!都[县市])|由|被|对|经|及|与))/;
  const genericForumPrefixRe =
    /^(?:某|该|有管辖权的?|涉案|相关|当地|本地|一审|二审|再审|原审|受诉|受理|审理|执行|管辖|各级|上级|下级)/;
  const forumSpanRe =
    /(?:(?![，。；、\s：:（）()'"`])[\u4e00-\u9fa5]){2,18}(?:高级人民法院|中级人民法院|基层人民法院|人民法院|金融法院|知识产权法院|互联网法院|海事法院|仲裁委员会|仲裁院)/g;
  while ((m = forumSpanRe.exec(content)) !== null) {
    let fCur = m[0];
    let fStart = m.index;
    for (let i = 0; i < 6; i += 1) {
      const tm = fCur.match(forumLeadTrimRe);
      if (!tm || tm[0].length === 0) break;
      const cand = fCur.slice(tm[0].length);
      const sm = cand.match(forumSuffixRe);
      if (!sm) break;
      const bodyLen = cand.length - sm[0].length;
      if (bodyLen < 2 && bodyLen !== 0 && !/^(?:某|该)/.test(cand)) break;
      fCur = cand;
      fStart += tm[0].length;
    }
    const finalSm = fCur.match(forumSuffixRe);
    if (!finalSm || fCur.length - finalSm[0].length < 2) continue;
    if (genericForumPrefixRe.test(fCur)) continue;
    forumSpans.push({ start: fStart, end: fStart + fCur.length });
  }
  const structuralSpans = [...orgSpans, ...forumSpans];

  // 2b. 带“律师”后缀的具名姓名
  const lawyerRe =
    /(?:^|[\s，。；、：:（）()\-|｜'"`的由为与和及]|事务所|主办|经办|合伙人|代理)([\u4e00-\u9fa5]{2,3})律师(?!事务所)/g;
  while ((m = lawyerRe.exec(content)) !== null) {
    const name = m[1];
    if (APPROVED_FICTIONAL_LAWYERS.has(name)) continue;
    if (GENERIC_LAWYER_PHRASE_RE.test(name)) continue;
    if (
      /(?:甲乙丙丁|代理|主办|经办|指导|协办|执业|团队|资深|出庭|保留|声明|该|某|白名单|外部|律所|专业|一般|全部|涉案|原告|被告|申请|对手|对方|客户|知名|优秀|普通|其他|多名|每位|对应|具体|上述|前述|写稿|受保护|保护|未核准|具名)$/.test(
        name
      )
    ) {
      continue;
    }
    violations.push({
      file: normalizedRel,
      ruleId: 'UNAPPROVED_LAWYER_NAME',
      message: `发现未经核准的具名律师姓名：${name}律师`,
      samples: [`${name}律师`],
    });
  }

  // 2c. 身份字段后的具名姓名（含冒号与无冒号职务及五类诉讼角色，支持空白分隔、案由衔接及通过/经银行衔接）
  const personFieldRe =
    /(?:主办律师|经办律师|代理律师|指导律师|协办律师|委托人|当事人|申请人|被申请人|原告|被告|第三人|法定代表人|实际控制人|实控人|创始人|董事长|副董事长|总经理|主办人|联系人|对接人)[:：]\s*([\u4e00-\u9fa5](?!某)[\u4e00-\u9fa5](?:(?![某诉被未已因的等]|(?:起|上|反|应|撤|抗)诉|(?:和|与|及|向|对|由|在|于|为|经|自|从|将|把|给)(?:原告|被告|申请人|被申请人|第三人|案外人|当事人|委托人|对方|某)|(?:通过|经过|诉称|辩称|提起|请求|主张|要求|支付|偿还|返还|赔偿|签署|签订|委托|代理|申请|提交|拒绝|同意|确认|履行|违约|提出|承担|作为|涉案|持有|控制|一案|纠纷|案件|合同|借款|买卖|股权|工程|租赁|担保|保证|抵押|质押|票据|保险|证券|信托|基金|合伙|劳动|劳务|侵权|物权|债权|债务|清算|破产|执行|仲裁|先生|女士|同志|等人))[\u4e00-\u9fa5])?)(?=[\s，。；、（）()|｜'"`\n]|先生|女士|同志|等人|等|一案|纠纷|案件|合同|借款|买卖|股权|建设工程|工程|租赁|担保|保证|抵押|质押|票据|保险|证券|信托|基金|合伙|知识产权|商标|专利|著作权|不正当竞争|劳动|劳务|侵权|物权|民间借贷|金融借款|融资租赁|保理|追偿权|债权|债务|清算|破产|执行|仲裁|通过|经过|经|自|从|将|把|给|诉|起诉|上诉|反诉|应诉|撤诉|请求|主张|要求|支付|偿还|返还|赔偿|签署|签订|委托|代理|辩称|诉称|申请|提起|提交|拒绝|同意|确认|履行|违约|提出|承担|作为|涉案|持有|控制|因|系|于|向|与|和|及|的|未|已|被|在|就|对|$)|(?:法定代表人|实际控制人|实控人|创始人|董事长|副董事长|总经理|联系人|对接人|原告|被告|申请人|被申请人|第三人)\s*([赵钱孙李周吴郑王冯陈褚卫蒋沈韩杨朱秦尤许何吕施张孔曹严华金魏陶姜戚谢邹喻柏水窦章云苏潘葛奚范彭郎鲁韦昌马苗凤花方俞任袁柳鲍史唐费廉岑薛雷贺倪汤滕殷罗毕郝邬安常乐于时傅皮齐康伍余元卜顾孟平黄和穆萧尹姚邵湛汪祁毛禹狄米贝明臧计伏成戴谈宋茅庞熊纪舒屈项祝董梁杜阮蓝闵席季麻强贾路娄危江童颜郭梅盛林刁钟徐邱骆高夏蔡田樊胡凌霍虞万支柯管卢莫经房裘缪解应宗丁宣邓郁单杭洪包诸左石崔吉钮龚程嵇邢滑裴陆荣翁荀羊於惠甄曲家封芮羿储靳松井段富巫乌焦巴弓牧山谷车侯全班仰秋仲伊宫宁仇栾甘厉戎祖武符刘景詹束龙叶幸司黎薄印宿白怀蒲鄂索咸籍赖卓蔺屠蒙池乔胥苍双闻莘党翟谭贡劳姬申扶堵冉宰桑桂濮牛寿通边燕冀浦尚农温别庄晏柴瞿阎连茹习宦艾鱼容向古易慎戈廖终居衡步耿满弘匡国文寇广禄东欧利蔚越隆师巩聂晁融冷辛阚那简饶空曾沙养鞠丰巢关相查后荆红游竺权盖益桓公](?!某)[\u4e00-\u9fa5](?:(?![某诉被未已因的等]|(?:起|上|反|应|撤|抗)诉|(?:和|与|及|向|对|由|在|于|为|经|自|从|将|把|给)(?:原告|被告|申请人|被申请人|第三人|案外人|当事人|委托人|对方|某)|(?:通过|经过|诉称|辩称|提起|请求|主张|要求|支付|偿还|返还|赔偿|签署|签订|委托|代理|申请|提交|拒绝|同意|确认|履行|违约|提出|承担|作为|涉案|持有|控制|一案|纠纷|案件|合同|借款|买卖|股权|工程|租赁|担保|保证|抵押|质押|票据|保险|证券|信托|基金|合伙|劳动|劳务|侵权|物权|债权|债务|清算|破产|执行|仲裁|先生|女士|同志|等人))[\u4e00-\u9fa5])?)(?=[\s，。；、（）()|｜'"`\n]|先生|女士|同志|等人|等|一案|纠纷|案件|合同|借款|买卖|股权|建设工程|工程|租赁|担保|保证|抵押|质押|票据|保险|证券|信托|基金|合伙|知识产权|商标|专利|著作权|不正当竞争|劳动|劳务|侵权|物权|民间借贷|金融借款|融资租赁|保理|追偿权|债权|债务|清算|破产|执行|仲裁|通过|经过|经|自|从|将|把|给|诉|起诉|上诉|反诉|应诉|撤诉|请求|主张|要求|支付|偿还|返还|赔偿|签署|签订|委托|代理|辩称|诉称|申请|提起|提交|拒绝|同意|确认|履行|违约|提出|承担|作为|涉案|持有|控制|因|系|于|向|与|和|及|的|未|已|被|在|就|对|$)/g;
  while ((m = personFieldRe.exec(content)) !== null) {
    const val = m[1] || m[2];
    if (APPROVED_FICTIONAL_LAWYERS.has(val) || APPROVED_FICTIONAL_DEMO_PERSONS.has(val)) continue;
    if (GENERIC_PERSON_VALUE_RE.test(val)) continue;
    if (!m[1] && m[2]) {
      const valEnd = m.index + m[0].length;
      const valStart = valEnd - m[2].length;
      if (structuralSpans.some((span) => valStart < span.end && valEnd > span.start)) {
        continue;
      }
    }
    if (/^(?:签字|身份|配偶|亲属|家属|名义|权限|依法|主张|提出|辩称|诉称|享有|取得|获得|承建|涉及|配合|代理|代表|负责|管理|审核|审批|复核|决策|承诺|担保|确认|同意|拒绝|支付|承担|签署|签订|发起|启动|推动|促成|正式|全面|未能|无法|向仲|向法|和解|和平|为此|姓名|电话|邮箱|地址|信息|名单|方式|行为|责任|义务|权利|利益|资产|股权|股份|账户|团队|内部|公司|企业|集团|机构|单位|部门|律师|律所|及其|以及|与其)/.test(val)) {
      continue;
    }
    violations.push({
      file: normalizedRel,
      ruleId: 'UNAPPROVED_PERSON_FIELD',
      message: `发现未经核准的身份字段姓名：${m[0]}`,
      samples: [m[0]],
    });
  }

  // 2d. 具体案号（全仓静态文件禁止直接出现案号字面量）
  const caseNoRe =
    /[（(]\s*(?:19|20)\d{2}\s*[）)][\u4e00-\u9fa5A-Za-z0-9]{1,12}(?:民初|民终|民申|民特|民辖终|财保|执保|执异|执复|执恢|刑初|刑终|行初|行终|破|仲裁|裁字)[第]?\s*\d{1,7}\s*号|\b(?:DP|DS|SH|SZ|G|M)(?:19|20)\d{2}\d{3,5}\b/g;
  const caseHits = content.match(caseNoRe);
  if (caseHits && caseHits.length > 0) {
    violations.push({
      file: normalizedRel,
      ruleId: 'CASE_NUMBER_IN_REPO',
      message: '仓库静态文件中禁止残留具体案号',
      samples: caseHits.slice(0, 3),
    });
  }

  // 3. 全部代码源码（.js / .mjs）零联网调用强制门禁（覆盖 scripts/ 与 tests/ 等全部脚本）
  if (normalizedRel.endsWith('.js') || normalizedRel.endsWith('.mjs')) {
    const netRules = [
      new RegExp('\\b' + 'fet' + 'ch\\s*\\(', 'g'),
      new RegExp('from\\s+[\'"]node:' + 'htt' + 'ps?[\'"]', 'g'),
      new RegExp('require\\(\\s*[\'"]' + 'htt' + 'ps?[\'"]\\s*\\)', 'g'),
      new RegExp('\\b' + 'XMLHttp' + 'Request\\b', 'g'),
      new RegExp('\\b' + 'Web' + 'Socket\\b', 'g'),
    ];
    for (const nr of netRules) {
      const hits = content.match(nr);
      if (hits && hits.length > 0) {
        violations.push({
          file: normalizedRel,
          ruleId: 'NETWORK_CALL_FORBIDDEN',
          message: '仓库脚本严禁包含联网请求调用',
          samples: hits.slice(0, 3),
        });
      }
    }
  }

  // 4. 可选外部私有正则扩展检查（供仓外私有词表防复发校验，不将敏感原文写入公开仓库）
  if (Array.isArray(options.extraPatterns)) {
    for (const ep of options.extraPatterns) {
      const re = ep.regex instanceof RegExp ? ep.regex : new RegExp(ep.regex, 'g');
      const hits = content.match(re);
      if (hits && hits.length > 0) {
        violations.push({
          file: normalizedRel,
          ruleId: ep.id || 'EXTRA_DENYLIST_MATCH',
          message: ep.message || '命中外部私有防复发规则',
          samples: hits.slice(0, 3),
        });
      }
    }
  }

  return violations;
}

export function auditPackageZeroDeps(pkgJson) {
  const violations = [];
  for (const field of [
    'dependencies',
    'devDependencies',
    'optionalDependencies',
    'peerDependencies',
  ]) {
    if (pkgJson[field] && Object.keys(pkgJson[field]).length > 0) {
      violations.push({
        file: 'package.json',
        ruleId: 'EXTERNAL_DEPENDENCY_FORBIDDEN',
        message: `禁止声明外部依赖字段 ${field}`,
        samples: Object.keys(pkgJson[field]),
      });
    }
  }
  return violations;
}

function collectFiles(dir, base = dir) {
  const results = [];
  for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
    if (entry.name === '.git' || entry.name === 'node_modules') continue;
    const full = path.join(dir, entry.name);
    if (entry.isDirectory()) {
      results.push(...collectFiles(full, base));
    } else if (entry.isFile()) {
      const ext = path.extname(entry.name).toLowerCase();
      if (TEXT_EXTENSIONS.has(ext) || entry.name === 'LICENSE') {
        results.push({
          fullPath: full,
          relPath: path.relative(base, full),
        });
      }
    }
  }
  return results;
}

test('E3 & F5: 统一默认门禁自证——同一份动态污染文本在全仓各类路径下均被逐类拦截，核准样例 0 误报', () => {
  // 全部污染字面量在运行时动态构造，保证测试源码本身 0 污染残留
  const winPath = ['C:', 'Users', 'demo_user', 'Desktop', 'case.docx'].join('\\');
  const cloudPath = ['G:', ['我的云端', '硬盘'].join(''), 'demo', 'file.md'].join('\\');
  const fakeKey = ['sk', '1234567890abcdefghijklmnop'].join('-');
  const unapprovedLawyer = ['周', '致诚', '律师'].join('');
  const unapprovedPersonField = ['委托人：', '周', '致诚'].join('');
  const unapprovedLeadLawyerField = ['主办律师：', '周', '致诚'].join('');
  const unapprovedNoColonController = ['实控人', '周', '致诚', '。'].join('');
  const unapprovedChairmanField = ['董事长：', '周', '致诚', '。'].join('');
  const unapprovedParenContact = ['联系人：', '周', '致诚', '（项目组）。'].join('');
  const unapprovedFirm = ['中正', '博达', '律师事务所'].join('');
  const suffixClashFirm = ['墨隅', '上海市甲乙丙丁律师事务所'].join('');
  const unapprovedCompany = ['华兴', '置业', '有限公司'].join('');
  const suffixClashCompany = ['墨隅', '星海有限公司'].join('');
  const mockCaseNo = ['（2023）', '京0101', '财保', '888号'].join('');
  const mockWxUrl = ['https://mp.wei', 'xin.qq.com/s/demoArticle123'].join('');
  const mockWxId = ['wx', 'id_demo123456'].join('');

  const combinedPollution = [
    `路径：${winPath} / ${cloudPath}`,
    `凭据：API_KEY=${fakeKey}，外链=${mockWxUrl}，账号=${mockWxId}`,
    `由${unapprovedFirm}${unapprovedLawyer}代理，${unapprovedPersonField}，${unapprovedLeadLawyerField}，相对方${unapprovedCompany}。`,
    `同后缀未知机构：${suffixClashFirm} 与 ${suffixClashCompany}。`,
    `法院作出${mockCaseNo}裁定书。`,
  ].join('\n');

  const expectedRules = [
    'LOCAL_WIN_USER_PATH',
    'LOCAL_CLOUD_DRIVE_PATH',
    'SECRET_TOKEN_LEAK',
    'WECHAT_ARTICLE_OR_ID_LEAK',
    'UNAPPROVED_LAW_FIRM',
    'UNAPPROVED_LAWYER_NAME',
    'UNAPPROVED_PERSON_FIELD',
    'UNAPPROVED_COMPANY_ENTITY',
    'CASE_NUMBER_IN_REPO',
  ];

  // 使用与全仓扫描完全一致的默认调用方式（不传任何开关），遍历文档/规则/示例/脚本/测试全部路径类型
  const representativePaths = [
    'README.md',
    'SKILL.md',
    'references/fingerprints.json',
    'examples/demo.md',
    'scripts/mock.mjs',
    'tests/mock.test.mjs',
  ];
  for (const targetPath of representativePaths) {
    const res = auditTextCleanliness(combinedPollution, targetPath);
    for (const ruleId of expectedRules) {
      assert.ok(
        res.some((v) => v.ruleId === ruleId),
        `路径 ${targetPath} 下默认门禁未能拦截 ${ruleId}，实际：${JSON.stringify(res)}`
      );
    }
    assert.ok(
      res.some((v) => v.ruleId === 'UNAPPROVED_LAW_FIRM' && v.samples.includes(suffixClashFirm)),
      `路径 ${targetPath} 下必须拦截含核准后缀的未知律所 ${suffixClashFirm}`
    );
    assert.ok(
      res.some((v) => v.ruleId === 'UNAPPROVED_COMPANY_ENTITY' && v.samples.includes(suffixClashCompany)),
      `路径 ${targetPath} 下必须拦截含核准后缀的未知企业 ${suffixClashCompany}`
    );
    assert.ok(
      res.some((v) => v.ruleId === 'UNAPPROVED_PERSON_FIELD' && v.samples.includes(unapprovedLeadLawyerField)),
      `路径 ${targetPath} 下必须拦截“主办律师：未核准姓名”字段`
    );
  }

  // 脚本与测试代码零联网调用及零外部依赖拦截（动态拼接防源码自触发）
  const netCallSnippet = `const r = await ${'fet' + 'ch'}("https://example.com");`;
  for (const codePath of ['scripts/mock.mjs', 'tests/mock.test.mjs']) {
    const netHit = auditTextCleanliness(netCallSnippet, codePath);
    assert.ok(netHit.some((v) => v.ruleId === 'NETWORK_CALL_FORBIDDEN'), `${codePath} 必须拦截联网调用`);
  }

  const dirtyPkg = auditPackageZeroDeps({ name: 'mock', dependencies: { lodash: '^4.17.21' } });
  assert.ok(dirtyPkg.some((v) => v.ruleId === 'EXTERNAL_DEPENDENCY_FORBIDDEN'));

  // 外部私有防复发扩展规则自证（不将真实敏感词写入公开测试文件）
  const extraHit = auditTextCleanliness('模拟外部自定义词命中', 'README.md', {
    extraPatterns: [{ id: 'CUSTOM_RELAPSE', regex: /模拟外部自定义词/g, message: '命中外部私有词表' }],
  });
  assert.ok(extraHit.some((v) => v.ruleId === 'CUSTOM_RELAPSE'));

  // F6 & F9 & F13 回归：逐姓名核验无冒号职务角色、五类无冒号诉讼角色、董事长冒号、中文括号结束边界，以及未核准姓名与已核准企业/法院同句相邻时的精准拦截
  const unapprovedNameA = '周' + '致诚';
  const unapprovedNameB = '赵' + '明远';
  const unapprovedLitigationRoles = ['原告', '被告', '申请人', '被申请人', '第三人'].map((role) => ({
    snippet: `${role}${unapprovedNameA}。`,
    expectedSamples: [`${role}${unapprovedNameA}`],
  }));
  const perNameCases = [
    { snippet: unapprovedNoColonController, expectedSamples: [`实控人${unapprovedNameA}`] },
    { snippet: unapprovedChairmanField, expectedSamples: [`董事长：${unapprovedNameA}`] },
    { snippet: unapprovedParenContact, expectedSamples: [`联系人：${unapprovedNameA}`] },
    ...unapprovedLitigationRoles,
    { snippet: `原告${unapprovedNameA}与星海有限公司签订合同。`, expectedSamples: [`原告${unapprovedNameA}`] },
    { snippet: `原告${unapprovedNameA}请求星海有限公司支付价款。`, expectedSamples: [`原告${unapprovedNameA}`] },
    { snippet: `申请人${unapprovedNameA}请求某中级人民法院撤销裁决。`, expectedSamples: [`申请人${unapprovedNameA}`] },
    { snippet: `申请人${unapprovedNameA}请求人民法院撤销裁决。`, expectedSamples: [`申请人${unapprovedNameA}`] },
    { snippet: `申请人${unapprovedNameA}向人民法院申请强制执行。`, expectedSamples: [`申请人${unapprovedNameA}`] },
    { snippet: `申请人${unapprovedNameA}请求上海市高级人民法院再审。`, expectedSamples: [`申请人${unapprovedNameA}`] },
    { snippet: `申请人${unapprovedNameA}在上海市高级人民法院申请再审。`, expectedSamples: [`申请人${unapprovedNameA}`] },
    { snippet: `申请人${unapprovedNameA}在某中级人民法院申请执行。`, expectedSamples: [`申请人${unapprovedNameA}`] },
    { snippet: `原告${unapprovedNameA}通过某银行支付价款。`, expectedSamples: [`原告${unapprovedNameA}`] },
    { snippet: `原告${unapprovedNameA}经某银行支付价款。`, expectedSamples: [`原告${unapprovedNameA}`] },
    { snippet: `原告${unapprovedNameA}通过星河银行支付价款。`, expectedSamples: [`原告${unapprovedNameA}`] },
    { snippet: `原告顾明轩诉被告${unapprovedNameB}合同纠纷一案。`, expectedSamples: [`被告${unapprovedNameB}`] },
    { snippet: `原告 ${unapprovedNameA}诉被告 ${unapprovedNameB}。`, expectedSamples: [`原告 ${unapprovedNameA}`, `被告 ${unapprovedNameB}`] },
    { snippet: `原告 ${unapprovedNameA}与星海有限公司签订合同。`, expectedSamples: [`原告 ${unapprovedNameA}`] },
    { snippet: `原告${'李' + '明和'}。`, expectedSamples: [`原告${'李' + '明和'}`] },
    { snippet: `原告${'李' + '明和'}诉被告沈墨言。`, expectedSamples: [`原告${'李' + '明和'}`] },
    {
      snippet: `原告${unapprovedNameA}诉被告${unapprovedNameB}。`,
      expectedSamples: [`原告${unapprovedNameA}`, `被告${unapprovedNameB}`],
    },
  ];
  for (const tc of perNameCases) {
    const pHits = auditTextCleanliness(tc.snippet, 'examples/raw-draft.md').filter(
      (v) => v.ruleId === 'UNAPPROVED_PERSON_FIELD'
    );
    const gotSamples = pHits.flatMap((v) => v.samples || []);
    assert.deepEqual(
      gotSamples,
      tc.expectedSamples,
      `默认身份门禁必须逐姓名精准拦截：${tc.snippet}，实际：${JSON.stringify(gotSamples)}`
    );
  }
  const approvedNewFormats =
    '实控人沈墨言。董事长：顾明轩。联系人：顾明轩（项目组）。原告顾明轩。被告沈墨言。第三人顾明轩。董事长签字有效。实控人及配偶配合。原告主张权利，被申请人提出反请求，第三人享有优先权。';
  assert.deepEqual(auditTextCleanliness(approvedNewFormats, 'examples/raw-draft.md'), []);

  // F7 成对污染自证：仅整串精确匹配 7 项公共荣誉称号才豁免，逐项测试十四组污染（额外字号含和/为/向防截短套白名单、企业后缀、完整称号追加通用/科技/投资/管理类及分支机构后缀）
  const unknownPrefix = ['墨', '隅'].join('');
  const hePrefix = ['致', '和'].join('');
  const weiPrefix = ['有', '为'].join('');
  const xiangPrefix = ['志', '向'].join('');
  const corpSuffixes = [
    ['有限', '公司'].join(''),
    ['科技', '有限公司'].join(''),
    ['投资', '有限公司'].join(''),
    ['投资管理', '有限公司'].join(''),
    ['资产管理', '有限公司'].join(''),
    ['基金管理', '有限公司'].join(''),
    ['商业管理', '有限公司'].join(''),
    ['分', '公司'].join(''),
    ['支', '公司'].join(''),
  ];
  for (const honorTitle of PUBLIC_LAW_FIRM_HONOR_EXACT_SET) {
    const honorPrefix = honorTitle.replace(/律师事务所$/, '');
    for (const extra of [unknownPrefix, hePrefix, weiPrefix, xiangPrefix]) {
      const pollutedFirm = `${honorPrefix}${extra}上海市甲乙丙丁律师事务所`;
      assert.ok(
        auditTextCleanliness(pollutedFirm, 'tests/polluted.test.mjs').some(
          (v) => v.ruleId === 'UNAPPROVED_LAW_FIRM'
        ),
        `附加额外字号（${extra}）的荣誉前缀未知律所不得截短套用白名单：${honorTitle}`
      );
    }
    const pollutedCorp = `${honorPrefix}${unknownPrefix}星海有限公司`;
    assert.ok(
      auditTextCleanliness(pollutedCorp, 'tests/polluted.test.mjs').some(
        (v) => v.ruleId === 'UNAPPROVED_COMPANY_ENTITY'
      ),
      `附加荣誉前缀的未知企业必须被拦截：${honorTitle}`
    );
    for (const cs of corpSuffixes) {
      const pollutedFullTitleCorp = `${honorTitle}${cs}`;
      assert.ok(
        auditTextCleanliness(pollutedFullTitleCorp, 'tests/polluted.test.mjs').some(
          (v) => v.ruleId === 'UNAPPROVED_COMPANY_ENTITY'
        ),
        `完整荣誉称号直接追加企业后缀（${cs}）必须被拦截：${honorTitle}`
      );
    }
  }
  assert.deepEqual(
    auditTextCleanliness(
      '上海市甲乙丙丁律师事务所曾获全国优秀律师事务所、省市级优秀律师事务所、省级优秀律师事务所、市级优秀律师事务所、北京市优秀律师事务所、上海市十佳律师事务所与年度国际仲裁律师事务所称号。',
      'tests/clean.test.mjs'
    ),
    []
  );

  // 经核准的干净示例在默认调用下必须 0 误报
  const cleanText =
    '本工具运行于本地 Node.js 环境，示例律所为上海市甲乙丙丁律师事务所，主办律师为陈晓峰律师、陈小峰律师，不涉及某科技制造企业隐私。';
  assert.deepEqual(auditTextCleanliness(cleanText, 'README.md'), []);
  assert.deepEqual(auditTextCleanliness(cleanText, 'tests/clean.test.mjs'), []);
  assert.deepEqual(auditPackageZeroDeps({ name: 'clean', version: '1.0.0' }), []);
});

test('G4 & F5: 全仓库全部 15 份文件（含模式 A 原稿、tests/ 与本门禁自身）统一默认扫描，违规数必须为 0', () => {
  const files = collectFiles(ROOT);
  const relPaths = files.map((f) => f.relPath.replace(/\\/g, '/')).sort();

  const expected15 = [
    'LICENSE',
    'README.md',
    'README_EN.md',
    'SKILL.md',
    'examples/raw-draft.md',
    'examples/redteam-audit-report.md',
    'examples/rewritten-strict.md',
    'examples/rewritten.md',
    'examples/surface-anonymized.md',
    'package.json',
    'references/fingerprints.json',
    'references/rewrite-playbook.md',
    'scripts/scan.mjs',
    'tests/privacy.test.mjs',
    'tests/scanner.test.mjs',
  ];
  assert.deepEqual(relPaths, expected15, '全仓扫描必须精确覆盖全部 15 份交付与测试文件');

  const allViolations = [];
  for (const f of files) {
    const text = fs.readFileSync(f.fullPath, 'utf8');
    allViolations.push(...auditTextCleanliness(text, f.relPath));
  }

  const pkg = JSON.parse(fs.readFileSync(path.join(ROOT, 'package.json'), 'utf8'));
  allViolations.push(...auditPackageZeroDeps(pkg));

  // 结构化去关联回归检查（F6）：确保核心规则保持跨行业泛化字符类，且禁止在字符类外追加单个案数词层级字面量
  const fpCfg = JSON.parse(fs.readFileSync(path.join(ROOT, 'references', 'fingerprints.json'), 'utf8'));
  const tierRule = fpCfg.rules.find((r) => r.id === 'MECH_MULTI_LEVEL_AUDIT');
  assert.ok(
    tierRule && tierRule.pattern.includes('[二三四五六七八九十两\\d]级'),
    'MECH_MULTI_LEVEL_AUDIT 必须保持通用多层级数词字符类，禁止退化为单个案字面量'
  );
  assert.ok(
    !/(?<!\[)[二三四五六七八九十两\d](?:级|审)/.test(tierRule.pattern),
    'MECH_MULTI_LEVEL_AUDIT 禁止在通用字符类之外硬编码具体数字层级审批/定案字面量'
  );

  assert.equal(
    allViolations.length,
    0,
    `仓库清洁度门禁发现违规：\n${JSON.stringify(allViolations, null, 2)}`
  );
});
