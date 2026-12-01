"""黑匣子留段与返修柜立案（仅标准库）。

两条相互独立、又能串联的规则：

1. 留段（retention）——一次回放按**完成次序**记录具名采样；结束时车间提交若干条
   "证实这一回故障"的要求，每条给出可充作证人的样本号与最低份数。板端只能在
   *未修剪的原始回放* 里真实存在的样本中挑选：

   * 同一采样不能在一条要求里被冒作两个不同证人（按不同样本号计数）；
   * 同一实存采样可以同时证明多条要求（多条要求各按不同样本号独立计数）；
   * 选出满足全部要求且总字节最少的一组实记录；总字节相同的组里取
     样本号排序后字典序较先的一组；
   * 介质（预算）有限，超出预算或缺失证人时报告"缺证的要求"，绝不拿已被覆盖
     的样本号充数。

2. 返修柜（cabinet）——柜员拿到封好的带回件（留段结果），掌握各采样号所属
   部件的保密状态与客户维修合同的证据门槛，只用**实际取到且该客户可读**的样本
   立案。多张够门槛的工单按收到顺序占用唯一的实物校验台；不够门槛的一单让位。

本模块不依赖解释器；``interpreter`` 在回放完成时用 :class:`Sample` 记录具名采样。
"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Iterable, Sequence

# 精确搜索的上限；教学用板一次回放的完成事件通常只有个位数。
MAX_EXACT_SAMPLES = 20

SampleNumber = int | str


# ---------------------------------------------------------------------------
# 排序：样本号可以是整数或字符串。整数按数值、字符串按字典序，类型分组保证
# 任意混合输入都有确定的先后。
# ---------------------------------------------------------------------------
def _num_key(n: SampleNumber):
    if isinstance(n, bool):          # bool 是 int 子类，单独处理避免歧义
        return (2, int(n))
    if isinstance(n, int):
        return (0, n)
    return (1, str(n))


def _sorted_numbers(numbers: Iterable[SampleNumber]) -> list[SampleNumber]:
    return sorted(numbers, key=_num_key)


def _lex_key(numbers: Iterable[SampleNumber]) -> tuple:
    return tuple(_num_key(n) for n in _sorted_numbers(numbers))


# ---------------------------------------------------------------------------
# 数据模型
# ---------------------------------------------------------------------------
@dataclass(frozen=True)
class Sample:
    """一条真实完成、存在于未修剪回放中的具名采样。

    ``seq`` 是完成次序（0 起），仅用于展示；选择与排序只看 ``number`` 与 ``size``。
    ``part`` 是采样所属部件，返修柜查保密状态时使用。
    """

    number: SampleNumber
    size: int
    part: str | None = None
    seq: int = -1

    def __post_init__(self):
        if isinstance(self.size, bool) or not isinstance(self.size, int):
            raise ValueError(f"采样 {self.number!r} 的字节数必须是整数")
        if self.size < 0:
            raise ValueError(f"采样 {self.number!r} 的字节数不能为负：{self.size}")


@dataclass(frozen=True)
class Requirement:
    """一条"证实故障"的原始要求：witnesses 中至少 min_count 个样本号作证。"""

    name: str
    witnesses: tuple[SampleNumber, ...] = ()
    min_count: int = 1

    def __post_init__(self):
        # 单条要求内按不同样本号计数：重复列出的号只算一次。
        object.__setattr__(self, "witnesses", tuple(dict.fromkeys(self.witnesses)))
        if isinstance(self.min_count, bool) or not isinstance(self.min_count, int):
            raise ValueError(f"要求 {self.name!r} 的最低份数必须是整数")
        if self.min_count < 0:
            raise ValueError(f"要求 {self.name!r} 的最低份数不能为负")


@dataclass
class RetentionResult:
    chosen: list[Sample]
    total_bytes: int
    budget: int
    fulfilled: bool
    unmet: list[Requirement]
    missing: dict[str, list[SampleNumber]]
    counts: dict[str, int]

    def numbers(self) -> list[SampleNumber]:
        return [s.number for s in self.chosen]

    def to_dict(self) -> dict:
        return {
            "budget": self.budget,
            "total_bytes": self.total_bytes,
            "fulfilled": self.fulfilled,
            "chosen_numbers": _sorted_numbers(self.numbers()),
            "chosen": [sample_to_dict(s) for s in self.chosen],
            "unmet": [r.name for r in self.unmet],
            "missing": self.missing,
            "counts": self.counts,
        }


# ---------------------------------------------------------------------------
# 留段选择
# ---------------------------------------------------------------------------
def select_retention(samples: Sequence[Sample],
                     requirements: Sequence[Requirement],
                     budget: int) -> RetentionResult:
    """从未修剪回放的真实采样中挑选满足全部要求的最省字节留段。

    ``samples`` 必须是**未修剪的原始回放**里全部完成的具名采样；见证号只有在
    此集合中真实存在才可能被选中。``budget`` 是受限介质可容纳的字节数（>=0）。
    """
    samples = list(samples)
    requirements = list(requirements)
    if isinstance(budget, bool) or not isinstance(budget, int) or budget < 0:
        raise ValueError(f"字节预算必须是非负整数，实际 {budget!r}")

    real: dict[SampleNumber, Sample] = {}
    for s in samples:
        if s.number in real:
            raise ValueError(f"样本号 {s.number!r} 在回放中重复出现，无法区分证人")
        real[s.number] = s

    # 每条要求的见证号里，哪些在原始回放中真实存在、哪些已被覆盖/不存在。
    missing: dict[str, list[SampleNumber]] = {}
    for r in requirements:
        gone = [w for w in r.witnesses if w not in real]
        if gone:
            missing[r.name] = gone

    # 只保留可能作证的样本：不是任何要求见证的样本选了也白费字节。
    witness_union = {w for r in requirements for w in r.witnesses}
    pool = [s for s in real.values() if s.number in witness_union]
    # 让小的先出现，尽早得到一个可剪枝的完整解。
    pool.sort(key=lambda s: (s.size, _num_key(s.number)))

    n = len(pool)
    if n > MAX_EXACT_SAMPLES:
        raise ValueError(
            f"留段精确搜索最多支持 {MAX_EXACT_SAMPLES} 个候选样本，实际 {n} 个；"
            "请先按部件/要求收窄候选"
        )

    req_index = {id(r): i for i, r in enumerate(requirements)}
    contrib: list[list[int]] = []
    for s in pool:
        contrib.append([i for i, r in enumerate(requirements)
                        if s.number in set(r.witnesses)])
    mins = [r.min_count for r in requirements]
    counts = [0] * len(requirements)
    chosen_idx: list[int] = []

    # best_full: 满足全部要求的候选，键 = (总字节, 样本号字典序)
    # best_partial: 无法全满足时，尽量多满足要求的候选，键 = (-满足数, 字节, 字典序)
    best_full: tuple[tuple, list[int]] | None = None
    best_partial: tuple[tuple, list[int]] | None = None

    def evaluate(total: int) -> None:
        nonlocal best_full, best_partial
        sat = sum(1 for i in range(len(requirements)) if counts[i] >= mins[i])
        numbers = [pool[i].number for i in chosen_idx]
        lex = _lex_key(numbers)
        if sat == len(requirements):
            key = (total, lex)
            if best_full is None or key < best_full[0]:
                best_full = (key, list(chosen_idx))
        pkey = (-sat, total, lex)
        if best_partial is None or pkey < best_partial[0]:
            best_partial = (pkey, list(chosen_idx))

    def recurse(i: int, total: int) -> None:
        # 一旦已有完整解，超过其字节数的分支不可能更好（再加只会更多或相等）。
        if best_full is not None and total > best_full[0][0]:
            return
        if i == n:
            evaluate(total)
            return
        # 不选
        recurse(i + 1, total)
        # 选
        s = pool[i]
        if total + s.size <= budget:
            for ri in contrib[i]:
                counts[ri] += 1
            chosen_idx.append(i)
            recurse(i + 1, total + s.size)
            chosen_idx.pop()
            for ri in contrib[i]:
                counts[ri] -= 1

    recurse(0, 0)

    if best_full is not None:
        chosen_idx = best_full[1]
        fulfilled = True
    else:
        chosen_idx = best_partial[1] if best_partial is not None else []
        fulfilled = False

    chosen = sorted((pool[i] for i in chosen_idx), key=lambda s: _num_key(s.number))
    final_counts: dict[str, int] = {}
    unmet: list[Requirement] = []
    for r in requirements:
        cnt = len(set(r.witnesses) & {s.number for s in chosen})
        final_counts[r.name] = cnt
        if cnt < r.min_count:
            unmet.append(r)

    # 即使 full 解存在，也重新核对（防御性）。
    fulfilled = fulfilled and not unmet
    return RetentionResult(
        chosen=chosen,
        total_bytes=sum(s.size for s in chosen),
        budget=budget,
        fulfilled=fulfilled,
        unmet=unmet,
        missing=missing,
        counts=final_counts,
    )


# 语义化别名
retain_segments = select_retention


# ---------------------------------------------------------------------------
# 返修柜：保密状态 + 工单 + 单一校验台
# ---------------------------------------------------------------------------
@dataclass(frozen=True)
class Ticket:
    """一张维修工单。``order`` 是收到顺序（小的先到）。"""

    id: str
    customer: str
    order: int = 0
    requirements: tuple[Requirement, ...] = ()

    def __post_init__(self):
        object.__setattr__(self, "requirements", tuple(self.requirements))
        if isinstance(self.order, bool) or not isinstance(self.order, int):
            raise ValueError(f"工单 {self.id!r} 的收到顺序必须是整数")


@dataclass
class Confidentiality:
    """各采样号所属部件的当前保密状态。

    ``part_of``：样本号 -> 部件名（样本自身的 ``part`` 作为兜底）。
    ``allowed``：部件名 -> 可读该部件样本的客户集合。
    ``direct``：样本号 -> 可读客户集合（优先于部件规则，便于外来工单覆盖）。
    """

    part_of: dict[SampleNumber, str] = field(default_factory=dict)
    allowed: dict[str, set[str]] = field(default_factory=dict)
    direct: dict[SampleNumber, set[str]] = field(default_factory=dict)

    def readable(self, sample: Sample, customer: str) -> bool:
        if sample.number in self.direct:
            return customer in self.direct[sample.number]
        part = self.part_of.get(sample.number, sample.part)
        if part is None:
            return False
        return customer in self.allowed.get(part, set())


@dataclass
class CabinetResult:
    served: list[Ticket]
    unserved: list[Ticket]
    bench_order: list[str]
    evidence: dict[str, list[SampleNumber]]
    reasons: dict[str, str]

    def to_dict(self) -> dict:
        return {
            "bench_order": self.bench_order,
            "served": [t.id for t in self.served],
            "unserved": [t.id for t in self.unserved],
            "evidence": {k: _sorted_numbers(v) for k, v in self.evidence.items()},
            "reasons": self.reasons,
        }


def _satisfy(available: set[SampleNumber],
             requirements: Sequence[Requirement]):
    """返回 (counts, unmet)。counts 为每条要求命中的不同样本号数。"""
    counts: dict[str, int] = {}
    unmet: list[Requirement] = []
    for r in requirements:
        cnt = len(set(r.witnesses) & available)
        counts[r.name] = cnt
        if cnt < r.min_count:
            unmet.append(r)
    return counts, unmet


def run_cabinet(retained: Sequence[Sample],
                tickets: Sequence[Ticket],
                confidentiality: Confidentiality) -> CabinetResult:
    """按收到顺序让够门槛的工单占用唯一校验台；不够的让位给后面的。

    只用**实际取到（留段内）且该客户可读**的样本。返回的是服务顺序：收到顺序里
    每一张够门槛的工单依次占台，不够门槛的被跳过，从而让后面的够证工单先办。
    """
    retained = list(retained)
    by_number = {s.number: s for s in retained}
    retained_numbers = set(by_number)

    order = sorted(range(len(tickets)), key=lambda i: (tickets[i].order, i))
    served: list[Ticket] = []
    unserved: list[Ticket] = []
    evidence: dict[str, list[SampleNumber]] = {}
    reasons: dict[str, str] = {}

    for i in order:
        t = tickets[i]
        readable_samples = [s for s in retained
                            if confidentiality.readable(s, t.customer)]
        readable_numbers = {s.number for s in readable_samples}
        counts, unmet = _satisfy(readable_numbers, t.requirements)
        if not unmet:
            served.append(t)
            # 用同一套最省字节逻辑取一份最小证据集（同样不许一问当两证人）。
            try:
                budget = sum(s.size for s in readable_samples)
                ev = select_retention(readable_samples, list(t.requirements), budget)
                evidence[t.id] = sorted(ev.numbers(), key=_num_key)
            except ValueError:
                # 可读样本过多超出精确搜索上限：退化为全部可读见证号，
                # 仍只用可读且实取的样本。
                used = set()
                for r in t.requirements:
                    used |= (set(r.witnesses) & readable_numbers)
                evidence[t.id] = sorted(used, key=_num_key)
            continue

        unserved.append(t)
        reasons[t.id] = _shortfall_text(t, unmet, retained_numbers, readable_numbers)

    return CabinetResult(
        served=served,
        unserved=unserved,
        bench_order=[t.id for t in served],
        evidence=evidence,
        reasons=reasons,
    )


def _shortfall_text(ticket: Ticket, unmet: Sequence[Requirement],
                    retained_numbers: set[SampleNumber],
                    readable_numbers: set[SampleNumber]) -> str:
    parts = []
    for r in unmet:
        wits = set(r.witnesses)
        got = wits & readable_numbers
        blocked = wits & retained_numbers - readable_numbers
        absent = wits - retained_numbers
        bits = [f"要求 {r.name} 需≥{r.min_count} 个证人，可读已取到 {len(got)} 个"]
        if blocked:
            bits.append("不可读: " + ",".join(map(str, _sorted_numbers(blocked))))
        if absent:
            bits.append("未取到: " + ",".join(map(str, _sorted_numbers(absent))))
        parts.append("；".join(bits))
    return "客户 %s 无法立案：" % ticket.customer + " | ".join(parts)


# ---------------------------------------------------------------------------
# 旧留段复核
# ---------------------------------------------------------------------------
@dataclass
class AuditResult:
    ok: bool
    problems: list[str]
    present: list[Sample]
    total_bytes: int
    missing: list[SampleNumber]
    over_budget: bool
    unmet: list[Requirement]
    is_minimal: bool | None
    optimal_total_bytes: int | None

    def to_dict(self) -> dict:
        return {
            "ok": self.ok,
            "problems": self.problems,
            "present_numbers": _sorted_numbers([s.number for s in self.present]),
            "total_bytes": self.total_bytes,
            "missing": self.missing,
            "over_budget": self.over_budget,
            "unmet": [r.name for r in self.unmet],
            "is_minimal": self.is_minimal,
            "optimal_total_bytes": self.optimal_total_bytes,
        }


def audit_retention(old, samples: Sequence[Sample],
                    requirements: Sequence[Requirement],
                    budget: int) -> AuditResult:
    """复核一份旧留段：样本号是否仍在未修剪回放中、是否超预算、是否仍满足要求。

    ``old`` 可以是样本号列表、:class:`Sample` 列表，或 :meth:`RetentionResult.to_dict`
    产出的字典。已被覆盖（原始回放中不存在）的样本号会被记为 missing，不能充数。
    """
    real = {s.number: s for s in samples}
    old_numbers = _normalize_old_numbers(old)

    problems: list[str] = []
    present: list[Sample] = []
    missing: list[SampleNumber] = []
    seen: set[SampleNumber] = set()
    duplicate = False
    for num in old_numbers:
        if num in seen:
            duplicate = True
            problems.append(
                f"样本号 {num!r} 重复出现：同一采样不能冒作两个不同证人")
            continue
        seen.add(num)
        if num not in real:
            missing.append(num)
            problems.append(
                f"样本号 {num!r} 在本次未修剪回放中无记录（可能已被覆盖），不得充数")
        else:
            present.append(real[num])

    total = sum(s.size for s in present)
    over_budget = total > budget
    if over_budget:
        problems.append(f"旧留段占 {total}B 超过介质预算 {budget}B")

    available = {s.number for s in present}
    _, unmet = _satisfy(available, requirements)
    for r in unmet:
        problems.append(
            f"要求 {r.name} 缺证：已有 {len(set(r.witnesses) & available)} 个证人，"
            f"至少需 {r.min_count} 个")

    optimal = select_retention(list(samples), list(requirements), budget)
    is_minimal: bool | None = None
    if optimal.fulfilled:
        same = (set(available) == set(optimal.numbers()))
        is_minimal = same and not missing and not over_budget and not unmet
        if not is_minimal and not duplicate:
            problems.append(
                f"不是当前预算下的规范留段；最省字节为 "
                f"{optimal.total_bytes}B 的 {_sorted_numbers(optimal.numbers())}")

    ok = not missing and not over_budget and not unmet and not duplicate
    return AuditResult(
        ok=ok,
        problems=problems,
        present=present,
        total_bytes=total,
        missing=missing,
        over_budget=over_budget,
        unmet=unmet,
        is_minimal=is_minimal,
        optimal_total_bytes=optimal.total_bytes if optimal.fulfilled else None,
    )


def _normalize_old_numbers(old) -> list[SampleNumber]:
    if isinstance(old, dict):
        if "chosen_numbers" in old:
            return list(old["chosen_numbers"])
        if "chosen" in old:
            return [c["number"] if isinstance(c, dict) else c for c in old["chosen"]]
        raise ValueError("旧留段字典需包含 chosen_numbers 或 chosen")
    out: list[SampleNumber] = []
    for item in old:
        out.append(item.number if isinstance(item, Sample) else item)
    return out


# ---------------------------------------------------------------------------
# JSON 读写（保持纯标准库、可离线交换）
# ---------------------------------------------------------------------------
def sample_to_dict(s: Sample) -> dict:
    return {"number": s.number, "size": s.size, "part": s.part, "seq": s.seq}


def samples_to_dict(samples: Sequence[Sample]) -> dict:
    return {"samples": [sample_to_dict(s) for s in samples]}


def parse_samples(data) -> list[Sample]:
    """接受 {"samples": [...]} / 留段结果 {"chosen": [...]} / 回放结果 JSON / 样本字典列表。"""
    if isinstance(data, dict):
        if "samples" in data:
            data = data["samples"]
        elif "chosen" in data:
            # 留段结果：chosen 已是带 size/part 的样本字典。
            data = data["chosen"]
        elif "records" in data:
            # 兼容回放输出：只有带 sample 名且已完成的记录才算真实采样。
            data = [
                {"number": r["sample"], "size": r.get("size", 0),
                 "part": r.get("part")}
                for r in data["records"]
                if r.get("sample") is not None and r.get("state") == "served"
            ]
        else:
            raise ValueError("样本文件需包含 samples 或 records")
    out = []
    for i, item in enumerate(data):
        if isinstance(item, Sample):
            out.append(item)
            continue
        size = item.get("size", item.get("bytes", 0))
        out.append(Sample(item["number"], int(size), item.get("part"),
                          int(item.get("seq", i))))
    return out


def requirement_to_dict(r: Requirement) -> dict:
    return {"name": r.name, "witnesses": list(r.witnesses), "min": r.min_count}


def parse_requirements(data) -> list[Requirement]:
    if isinstance(data, dict):
        data = data["requirements"]
    out = []
    for i, item in enumerate(data):
        if isinstance(item, Requirement):
            out.append(item)
            continue
        out.append(Requirement(
            name=item.get("name", f"R{i}"),
            witnesses=tuple(item.get("witnesses", item.get("of", ()))),
            min_count=int(item.get("min", item.get("min_count",
                                                    item.get("at_least", 1)))),
        ))
    return out


def parse_tickets(data) -> list[Ticket]:
    if isinstance(data, dict):
        data = data["tickets"]
    out = []
    for i, item in enumerate(data):
        if isinstance(item, Ticket):
            out.append(item)
            continue
        reqs = item.get("requirements")
        if reqs is None:
            reqs = [{"name": item.get("name", "evidence"),
                     "witnesses": item.get("witnesses", ()),
                     "min": item.get("min", 1)}]
        out.append(Ticket(
            id=str(item.get("id", f"T{i}")),
            customer=str(item["customer"]),
            order=int(item.get("order", i)),
            requirements=tuple(parse_requirements(reqs)),
        ))
    return out


def parse_confidentiality(data) -> Confidentiality:
    if isinstance(data, Confidentiality):
        return data
    part_of = dict(data.get("part_of", {}))
    allowed = {k: set(v) for k, v in data.get("allowed", {}).items()}
    direct = {k: set(v) for k, v in data.get("direct", {}).items()}
    return Confidentiality(part_of=part_of, allowed=allowed, direct=direct)
