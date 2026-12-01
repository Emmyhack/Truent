//! A `revm` execution inspector that records the call/storage structure of
//! a transaction as a `Vec<TraceEvent>`, which
//! [`truent_dynamic_core::detect_reentrancy`] then analyzes.
//!
//! This is the piece that makes reentrancy detection actually fire on real
//! compiled contracts: the chain-agnostic engine proved the *analysis*
//! offline against synthetic traces, and this produces the *real* traces
//! from live EVM execution.

use revm::bytecode::opcode;
use revm::interpreter::interpreter_types::{InputsTr, Jumps};
use revm::interpreter::{CallInputs, CallOutcome, InstructionResult, Interpreter};
use revm::Inspector;
use truent_dynamic_core::TraceEvent;

/// Accumulates [`TraceEvent`]s over the course of one transaction. A fresh
/// one is used per top-level call so `events` holds exactly that call's
/// trace.
#[derive(Debug, Default, Clone)]
pub struct ReentrancyInspector {
    pub events: Vec<TraceEvent>,
}

impl ReentrancyInspector {
    pub fn take_events(&mut self) -> Vec<TraceEvent> {
        std::mem::take(&mut self.events)
    }
}

/// A call frame ends "successfully" (did not revert/halt) only for the
/// normal-return instruction results. Matching the two stable success
/// variants explicitly — rather than depending on an `is_ok()`/`is_revert()`
/// helper whose presence varies across revm versions — keeps this robust:
/// anything that isn't a clean return counts as reverted, which is the
/// conservative choice for reentrancy (a re-entry that halts didn't
/// successfully drain anything).
fn frame_reverted(result: InstructionResult) -> bool {
    !matches!(result, InstructionResult::Return | InstructionResult::Stop)
}

impl<CTX> Inspector<CTX> for ReentrancyInspector {
    fn call(&mut self, _context: &mut CTX, inputs: &mut CallInputs) -> Option<CallOutcome> {
        self.events.push(TraceEvent::CallBegin {
            address: inputs.target_address.into_array(),
        });
        None
    }

    fn call_end(&mut self, _context: &mut CTX, _inputs: &CallInputs, outcome: &mut CallOutcome) {
        self.events.push(TraceEvent::CallEnd {
            reverted: frame_reverted(outcome.result.result),
        });
    }

    fn step(&mut self, interp: &mut Interpreter, _context: &mut CTX) {
        // A single u8 compare per executed opcode: cheap enough for the
        // modest run counts a fuzzing session drives, and the only way to
        // attribute storage writes to the executing contract without
        // diffing full state.
        if interp.bytecode.opcode() == opcode::SSTORE {
            self.events.push(TraceEvent::StorageWrite {
                address: interp.input.target_address().into_array(),
            });
        }
    }
}
