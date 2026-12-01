//! Performance benchmarks for the invariant DSL pipeline.
//!
//! Measures each stage an invariant goes through:
//! - parsing source text into an `Expression`
//! - type checking the expression against registered state variables
//! - evaluating the expression against concrete state
//!
//! Run with `cargo bench -p truent-dsl-parser`.

use criterion::{black_box, criterion_group, criterion_main, BenchmarkId, Criterion};
use truent_core::evaluator::{Evaluator, ExecutionContext, Value};
use truent_core::model::Expression;
use truent_core::type_checker::TypeChecker;
use truent_core::types::Type;
use truent_dsl_parser::parse_invariant;

const SIMPLE: &str = "invariant Simple { balance >= 0 }";

const COMPLEX: &str = "invariant Complex {
    (amount > 0 && fee >= min_fee) || (priority == 1 && fee >= min_priority_fee)
}";

const CONSERVATION: &str = "invariant Conservation {
    reserve_a * reserve_b >= k && total_supply == user_a + user_b + user_c
}";

/// Variables used by the fixed sources above.
const NAMED_VARS: &[&str] = &[
    "balance",
    "amount",
    "fee",
    "min_fee",
    "priority",
    "min_priority_fee",
    "reserve_a",
    "reserve_b",
    "k",
    "total_supply",
    "user_a",
    "user_b",
    "user_c",
];

/// `invariant Chain { x0 > 0 && x1 > 0 && ... }` with `n` clauses.
fn chained_comparisons(n: usize) -> String {
    let body = (0..n)
        .map(|i| format!("x{i} > 0"))
        .collect::<Vec<_>>()
        .join(" && ");
    format!("invariant Chain {{ {body} }}")
}

/// `invariant Sum { x0 + x1 + ... >= 0 }` with `n` terms.
fn long_sum(n: usize) -> String {
    let body = (0..n)
        .map(|i| format!("x{i}"))
        .collect::<Vec<_>>()
        .join(" + ");
    format!("invariant Sum {{ {body} >= 0 }}")
}

fn parse(src: &str) -> Expression {
    parse_invariant(src)
        .unwrap_or_else(|e| panic!("benchmark source failed to parse `{src}`: {e:?}"))
        .expression
}

fn var_names(generated: usize) -> impl Iterator<Item = String> {
    NAMED_VARS
        .iter()
        .map(|s| s.to_string())
        .chain((0..generated).map(|i| format!("x{i}")))
}

fn type_checker(generated: usize) -> TypeChecker {
    let mut checker = TypeChecker::new();
    for name in var_names(generated) {
        checker.register_state_var(name, Type::U64);
    }
    checker
}

fn evaluator(generated: usize) -> Evaluator {
    let mut ctx = ExecutionContext::new();
    for name in var_names(generated) {
        ctx.set_state(name, Value::U64(1));
    }
    Evaluator::new(ctx)
}

const SCALING_SIZES: [usize; 4] = [1, 10, 50, 100];

fn bench_parser(c: &mut Criterion) {
    for (name, src) in [
        ("parse_simple", SIMPLE),
        ("parse_complex", COMPLEX),
        ("parse_conservation", CONSERVATION),
    ] {
        c.bench_function(name, |b| b.iter(|| parse_invariant(black_box(src))));
    }

    let mut group = c.benchmark_group("parse_chain_length");
    for n in SCALING_SIZES {
        let src = chained_comparisons(n);
        parse(&src);
        group.bench_with_input(BenchmarkId::from_parameter(n), &src, |b, src| {
            b.iter(|| parse_invariant(black_box(src)))
        });
    }
    group.finish();
}

fn bench_type_checker(c: &mut Criterion) {
    let checker = type_checker(*SCALING_SIZES.last().unwrap());

    for (name, src) in [
        ("type_check_simple", SIMPLE),
        ("type_check_complex", COMPLEX),
        ("type_check_conservation", CONSERVATION),
    ] {
        let expr = parse(src);
        checker
            .check_expr(&expr)
            .unwrap_or_else(|e| panic!("`{src}` failed to type check: {e:?}"));
        c.bench_function(name, |b| b.iter(|| checker.check_expr(black_box(&expr))));
    }

    let mut group = c.benchmark_group("type_check_chain_length");
    for n in SCALING_SIZES {
        let expr = parse(&chained_comparisons(n));
        group.bench_with_input(BenchmarkId::from_parameter(n), &expr, |b, expr| {
            b.iter(|| checker.check_expr(black_box(expr)))
        });
    }
    group.finish();
}

fn bench_evaluator(c: &mut Criterion) {
    let eval = evaluator(*SCALING_SIZES.last().unwrap());

    for (name, src) in [
        ("eval_simple", SIMPLE),
        ("eval_complex", COMPLEX),
        ("eval_conservation", CONSERVATION),
    ] {
        let expr = parse(src);
        eval.evaluate(&expr)
            .unwrap_or_else(|e| panic!("`{src}` failed to evaluate: {e:?}"));
        c.bench_function(name, |b| b.iter(|| eval.evaluate(black_box(&expr))));
    }

    let mut group = c.benchmark_group("eval_sum_length");
    for n in SCALING_SIZES {
        let expr = parse(&long_sum(n));
        eval.evaluate(&expr)
            .unwrap_or_else(|e| panic!("sum of {n} failed to evaluate: {e:?}"));
        group.bench_with_input(BenchmarkId::from_parameter(n), &expr, |b, expr| {
            b.iter(|| eval.evaluate(black_box(expr)))
        });
    }
    group.finish();
}

fn bench_end_to_end(c: &mut Criterion) {
    let checker = type_checker(0);
    let eval = evaluator(0);
    c.bench_function("parse_check_eval_conservation", |b| {
        b.iter(|| {
            let expr = parse_invariant(black_box(CONSERVATION)).unwrap().expression;
            checker.check_expr(&expr).unwrap();
            eval.evaluate(&expr).unwrap()
        })
    });
}

criterion_group!(
    benches,
    bench_parser,
    bench_type_checker,
    bench_evaluator,
    bench_end_to_end
);
criterion_main!(benches);
