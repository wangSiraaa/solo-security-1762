"""命令行入口：analyze / deliver / replay / check / retain / cabinet / audit，全程离线。"""
from __future__ import annotations

import argparse
import json
import sys

from .analyzer import analyze
from .blackbox import (
    audit_retention,
    parse_confidentiality,
    parse_requirements,
    parse_samples,
    parse_tickets,
    run_cabinet,
    sample_to_dict,
    select_retention,
)
from .deliver import build_config, load_config, save_config, verify_fingerprints
from .interpreter import ReplayError, replay
from .model import ISOLATED, SHARED
from .parser import parse_board_file, parse_program_file


def _print_analysis(result) -> None:
    print(f"程序 {result.program.name} 的静态分析结果"
          + (f"（板卡 {result.board.name}）" if result.board else "（未绑定板卡）"))
    print("=" * 72)
    for mr in result.mode_reports.values():
        print(f"[模式 {mr.name}] 入口 {mr.entry}  前台峰值 {mr.fg_peak}B  "
              f"前台执行 {mr.fg_time}us")
        print(f"    最长封闭区间: high {mr.max_closed['high']}us / "
              f"low {mr.max_closed['low']}us")
        print(f"    开放中断点 {len(mr.open_points)} 个:")
        for op in mr.open_points:
            print(f"      - {op.op_id}  开放={','.join(op.mask) or '无'}")
    print("-" * 72)
    for lr in result.level_reports.values():
        verdict = "—" if lr.meets_deadline is None else ("达标" if lr.meets_deadline else "违约")
        print(f"[中断 {lr.level}] handler={lr.handler} 到达上界 {lr.arrivals}/周期")
        print(f"    处理峰值 {lr.handler_peak}B  嵌套峰值 {lr.nested_peak}B  "
              f"处理时间 C={lr.handler_time}us  最长封闭 W={lr.max_closed}us")
        print(f"    最坏延迟 {lr.worst_latency}us  最坏响应 {lr.worst_response}us "
              f"最晚响应 {lr.deadline}us -> {verdict}")
    print("-" * 72)
    period_verdict = ("—" if result.meets_period is None
                      else "满足" if result.meets_period else "超载")
    print(f"每周期最少占用 {result.period_load}us / 采样周期 {result.period}us -> {period_verdict}")
    if result.plans:
        for plan in result.plans.values():
            print(f"[栈接法 {plan.model}] 需 {plan.peak}B，空闲总量 {plan.free_total}B")
            for r in plan.regions:
                where = "放不进" if r.start is None else f"[{r.start},{r.end})"
                print(f"    {r.name}: {r.size}B -> {where}")
            print(f"    结论: {'可装入' if plan.fits else '不可装入'}")
    print("=" * 72)
    if result.gaps:
        print("未获保证的具体缺口：")
        for g in result.gaps:
            print(f"  ✗ {g}")
    else:
        print("所有承诺（峰值/响应/周期/内存）均满足。")


def _split_board_ref(ref: str):
    """板卡引用形式：路径 或 路径:板卡名（仅在路径本身不存在时才按冒号拆分）。"""
    import os
    if not os.path.exists(ref) and ":" in ref:
        path, name = ref.rsplit(":", 1)
        return path, name
    return ref, None


def _cmd_analyze(args) -> int:
    prog = parse_program_file(args.program)
    board = parse_board_file(*_split_board_ref(args.board)) if args.board else None
    result = analyze(prog, board)
    _print_analysis(result)
    return 0 if result.ok else 2


def _cmd_deliver(args) -> int:
    prog = parse_program_file(args.program)
    board = parse_board_file(*_split_board_ref(args.board))
    result = analyze(prog, board)
    if result.gaps and not args.force:
        _print_analysis(result)
        print("\n存在缺口，拒绝交付。修复缺口或显式 --force（仍只能交付放得下的栈接法）。",
              file=sys.stderr)
        return 2
    try:
        cfg = build_config(result, args.stack_model)
    except ValueError as exc:
        print(f"交付失败: {exc}", file=sys.stderr)
        return 2
    save_config(cfg, args.out)
    print(f"已交付配置 {args.out}（栈接法 {args.stack_model}），"
          f"本地解释器可直接 replay；指纹已绑定程序与板卡源文件。")
    if result.gaps:
        print("注意：--force 交付，配置仍受限于已满足的内存/栈项，其余缺口见分析报告。",
              file=sys.stderr)
    return 0


def _cmd_replay(args) -> int:
    cfg = load_config(args.config)
    with open(args.events, "r", encoding="utf-8") as fh:
        event_list = json.load(fh)
    try:
        result = replay(cfg, event_list, mode=args.mode,
                        base_dir=args.base_dir)
    except ReplayError as exc:
        print(f"回放被拒绝: {exc}", file=sys.stderr)
        return 3
    print(f"回放记录（模式 {result.mode}，栈接法 {result.stack_model}）")
    print("-" * 72)
    for rec in result.records:
        print(f"#{rec.seq} {rec.level:4s} 到达={rec.arrival:5d}us "
              f"启动={rec.started if rec.started is not None else '-':>5} "
              f"完成={rec.finished if rec.finished is not None else '-':>5} "
              f"延迟={rec.latency if rec.latency is not None else '-':>5}us "
              f"响应={rec.response if rec.response is not None else '-':>5}us "
              f"[{rec.state}]")
    print(f"实测栈峰值 {result.peak_bytes}B / 配置容量 {result.capacity_bytes}B；"
          f"回放历时 {result.finished_at}us")
    if result.samples:
        print(f"黑匣子具名采样（按完成次序 {len(result.samples)} 份）:")
        for s in result.samples:
            print(f"  #{s.number} {s.size}B 完成序号 {s.seq}"
                  + (f" 部件={s.part}" if s.part else ""))
    if result.violations:
        print("回放违约：")
        for v in result.violations:
            print(f"  ✗ {v}")
    else:
        print("回放全部满足交付配置中的保证。")
    if args.json_out:
        data = {
            "ok": result.ok,
            "peak_bytes": result.peak_bytes,
            "capacity_bytes": result.capacity_bytes,
            "finished_at": result.finished_at,
            "records": [rec.__dict__ for rec in result.records],
            "samples": [sample_to_dict(s) for s in result.samples],
            "violations": result.violations,
        }
        with open(args.json_out, "w", encoding="utf-8") as fh:
            json.dump(data, fh, ensure_ascii=False, indent=2)
    return 0 if result.ok else 2


def _load_json(path: str):
    with open(path, "r", encoding="utf-8") as fh:
        return json.load(fh)


def _retention_samples(args) -> list:
    """从回放结果 JSON 或样本文件读入未修剪回放的具名采样。"""
    data = _load_json(args.samples)
    return parse_samples(data)


def _cmd_retain(args) -> int:
    try:
        samples = _retention_samples(args)
        requirements = parse_requirements(_load_json(args.requirements))
        result = select_retention(samples, requirements, args.budget)
    except (ValueError, KeyError) as exc:
        print(f"留段失败: {exc}", file=sys.stderr)
        return 2

    print(f"留段：介质预算 {args.budget}B，实际选取 {result.total_bytes}B")
    print(f"  选取样本号: {', '.join(map(str, result.numbers())) or '（无）'}")
    for s in result.chosen:
        print(f"    #{s.number} {s.size}B" + (f" 部件={s.part}" if s.part else ""))
    for r in requirements:
        got = result.counts.get(r.name, 0)
        mark = "✓" if got >= r.min_count else "✗"
        print(f"  {mark} 要求 {r.name} 需≥{r.min_count}，命中 {got}")
    if result.missing:
        print("  原始回放中不存在的见证号（不得充数）：")
        for name, nums in result.missing.items():
            print(f"    {name}: {', '.join(map(str, nums))}")
    if not result.fulfilled:
        print("  缺证的要求：", file=sys.stderr)
        for r in result.unmet:
            print(f"    ✗ {r.name}（需≥{r.min_count}，实有 {result.counts.get(r.name, 0)}）",
                  file=sys.stderr)
    if args.json_out:
        with open(args.json_out, "w", encoding="utf-8") as fh:
            json.dump(result.to_dict(), fh, ensure_ascii=False, indent=2)
            fh.write("\n")
    return 0 if result.fulfilled else 2


def _cmd_cabinet(args) -> int:
    try:
        retained = parse_samples(_load_json(args.retained))
        tickets = parse_tickets(_load_json(args.tickets))
        conf = parse_confidentiality(_load_json(args.confidentiality))
        result = run_cabinet(retained, tickets, conf)
    except (ValueError, KeyError) as exc:
        print(f"立案失败: {exc}", file=sys.stderr)
        return 2

    print(f"返修柜：实取留段 {len(retained)} 份，工单 {len(tickets)} 张（按收到顺序）")
    print(f"  占用校验台顺序: {', '.join(result.bench_order) or '（无）'}")
    for t in result.served:
        ev = ", ".join(map(str, result.evidence.get(t.id, [])))
        print(f"  ✓ 工单 {t.id}（客户 {t.customer}）立案，证据: {ev}")
    for t in result.unserved:
        print(f"  ✗ 工单 {t.id}（客户 {t.customer}）让位")
        print(f"      {result.reasons.get(t.id, '')}")
    if args.json_out:
        with open(args.json_out, "w", encoding="utf-8") as fh:
            json.dump(result.to_dict(), fh, ensure_ascii=False, indent=2)
            fh.write("\n")
    return 0 if not result.unserved else 1


def _cmd_audit(args) -> int:
    try:
        samples = parse_samples(_load_json(args.samples))
        requirements = parse_requirements(_load_json(args.requirements))
        old = _load_json(args.old)
        result = audit_retention(old, samples, requirements, args.budget)
    except (ValueError, KeyError) as exc:
        print(f"复核失败: {exc}", file=sys.stderr)
        return 2

    print(f"旧留段复核：{len(result.present)} 份仍在回放中，共 {result.total_bytes}B"
          f" / 预算 {args.budget}B")
    present_nums = [s.number for s in result.present]
    print(f"  现存样本号: {', '.join(map(str, present_nums)) or '（无）'}")
    if result.missing:
        print(f"  已消失（被覆盖，不得充数）: "
              f"{', '.join(map(str, result.missing))}")
    for p in result.problems:
        print(f"  ✗ {p}")
    if result.ok:
        verdict = "可复核" if result.is_minimal is not False else "可复核（但非最省）"
        print(f"  结论: {verdict}")
    else:
        print("  结论: 旧留段不足以复核")
    if args.json_out:
        with open(args.json_out, "w", encoding="utf-8") as fh:
            json.dump(result.to_dict(), fh, ensure_ascii=False, indent=2)
            fh.write("\n")
    return 0 if result.ok else 2


def _cmd_check(args) -> int:
    cfg = load_config(args.config)
    problems = verify_fingerprints(cfg, base_dir=args.base_dir)
    if problems:
        for p in problems:
            print(f"✗ {p}")
        return 2
    print("✓ 程序与板卡指纹均与交付配置一致，峰值/响应保证仍然有效，可回放。")
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="fwstack",
        description="完全离线的固件栈检查与装板工具（普通调用/互斥模式/两级标记中断）",
    )
    sub = parser.add_subparsers(dest="cmd", required=True)

    p = sub.add_parser("analyze", help="静态分析程序（可带板卡），报告峰值/响应/内存缺口")
    p.add_argument("program")
    p.add_argument("board", nargs="?")
    p.set_defaults(func=_cmd_analyze)

    p = sub.add_parser("deliver", help="生成可回放的交付配置 JSON")
    p.add_argument("program")
    p.add_argument("board")
    p.add_argument("--stack-model", choices=[SHARED, ISOLATED], required=True)
    p.add_argument("--out", required=True)
    p.add_argument("--force", action="store_true", help="有非内存缺口时仍尝试交付")
    p.set_defaults(func=_cmd_deliver)

    p = sub.add_parser("replay", help="用本地解释器回放短事件列，取回采样记录")
    p.add_argument("config")
    p.add_argument("events")
    p.add_argument("--mode")
    p.add_argument("--base-dir", default=".")
    p.add_argument("--json-out")
    p.set_defaults(func=_cmd_replay)

    p = sub.add_parser("check", help="校验交付配置的源文件指纹是否仍有效")
    p.add_argument("config")
    p.add_argument("--base-dir", default=".")
    p.set_defaults(func=_cmd_check)

    p = sub.add_parser("retain", help="从未修剪回放的具名采样中选最省字节的留段")
    p.add_argument("samples", help="回放结果 JSON（replay --json-out）或样本文件")
    p.add_argument("requirements", help="留段要求 JSON")
    p.add_argument("--budget", type=int, required=True, help="受限介质字节数（>=0）")
    p.add_argument("--json-out")
    p.set_defaults(func=_cmd_retain)

    p = sub.add_parser("cabinet", help="返修柜：按收到顺序让够证工单占用唯一校验台")
    p.add_argument("retained", help="已取回的留段 JSON")
    p.add_argument("tickets", help="工单 JSON")
    p.add_argument("confidentiality", help="保密状态 JSON")
    p.add_argument("--json-out")
    p.set_defaults(func=_cmd_cabinet)

    p = sub.add_parser("audit", help="复核旧留段：样本号是否仍真实、是否仍够证")
    p.add_argument("old", help="旧留段 JSON 或样本号列表")
    p.add_argument("samples", help="本次未修剪回放 JSON")
    p.add_argument("requirements", help="留段要求 JSON")
    p.add_argument("--budget", type=int, required=True)
    p.add_argument("--json-out")
    p.set_defaults(func=_cmd_audit)

    args = parser.parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    sys.exit(main())
