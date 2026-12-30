# Choosing and maintaining a proof

A checker can find a missing package by independently comparing two lists.
A proof can establish that the checker's sort and comparison implement
the intended multiset relation for every supported size and order. A third
question remains. Does the list represent the right packages in the first
place? That requires evidence about the external system.

Use this decision when adding a profile, widening its grammar or changing a
shared proof. The [assurance matrix](assurance-matrix.md) also covers domains
where a tested reference implementation is the preferred approach.

## Decide before implementation

| Question | Evidence in favor of a proof | If the evidence is missing |
| --- | --- | --- |
| Is the claim stable and precise? | A reviewer can describe allowed outputs and give counterexamples independent of the scanner. | Write examples, compare real tools and settle ambiguities first. |
| Is the risk important? | A plausible change could silently corrupt evidence across many scans, or a consumer needs a universal property. | Start with a focused regression and measure the remaining risk. |
| Does the proof remove an assumption? | The theorem connects the executed function to an independently stated property through the relevant boundary. | Check the adapter or decoder where facts can disappear. |
| What would a simpler method miss? | An invariant involves arbitrary orders, multiplicity, paths or layer histories that examples only sample. | Compare against a small independent implementation on the same inputs. |
| Can we maintain it? | A reviewer can explain the contract, inspect changes to shared definitions and rerun external checks. | Narrow the claim or keep a tested implementation with explicit limits. |

Document the decision as **prove**, **test independently**, **observe the
external system**, or **defer pending evidence**. Different parts of one
domain can use different methods. For instance, replay npm for selector
semantics and prove occurrence-preserving comparison across resolvers.

## Current evidence worth retaining

- [dpkg correspondence](../../verification/lean/Candidate.lean) specifies
  permutations including multiplicity. [The checker proof](../../verification/lean/CheckerProof.lean)
  uses strict source line order to justify a sorted comparison. The
  [document theorem](../../verification/lean/ProjectionProof.lean) includes
  the native JSON projection. The caller still supplies the path and digest.
- [npm placement](../../verification/lean/NpmProof.lean) connects the two
  byte streams and reported placement count. The [graph draft](../../verification/lean/NpmGraphProof.lean)
  additionally checks edges relative to its model. Both sides use the
  [selector rules](../../verification/lean/NpmGraphSpec.lean) through that
  model. A mistake there can leave the graph theorem true.
- [Shared graph comparison](../../verification/lean/OccurrenceGraphProof.lean)
  covers exact membership and duplicate rejection. Relabeling preserves
  the decision under an injective mapping. Check that premise on real IDs.
- [OCI assembly](../../verification/lean/FsProof.lean) relates the assembled
  tree to visibility across accepted layer plans. Planning and path
  interpretation need independent examples. [Merge](../../verification/merge/README.md)
  starts at projected rows and a proposed mapping. Its JSON adapter and
  the actual standard exports need separate tests.

The [inventory verifier guide](../../verification/lean/README.md) describes
I/O, hashing, runtime and resource assumptions. Trace the exported theorem
through [the executable](../../verification/lean/CLI.lean) and
[launcher](../../verification/lean/verify.py) to the reported claim.
A theorem on a finite table calculation, a proof on projected records and a
check over original bytes have different boundaries.

## Test the case for additional work

Run a clean control first. Keep the contract and the expected labels fixed
while comparing implementations.

| Change under test | What to observe |
| --- | --- |
| Collector drops a placement | Compare existing tests, a simple independent reference and the verifier on the same resulting bytes. Separate any benefit of a new input. |
| Candidate redirects a link while keeping valid IDs | The graph check rejects it. A placement-only check may correctly accept it. |
| Checker narrows the sort key | Rebuild the proof against the unchanged relation. Also test a correct document spanning the new boundary to establish actual behavior. |
| Shared range rule changes | Replay the official manager on both sides of the boundary even when all proofs compile. |

As an example, a v0.3.39 run of the [dpkg experiment](../../verification/dpkg/README.md#collector-fault-experiment)
detected 16 of 22 edits in the selected Go tests and 20 in the fixed
positive suite. On the designated inputs the expected rows, independent
Go reference and Lean verifier each detected 22. The two fixed-suite
misses both used the additional [mixed input](../../verification/dpkg/experiment.py).
The reference assumes prevalidated status inputs. These results support
adding the input and maintaining an independent comparison. They measure
neither equivalence on arbitrary inputs nor the value of a universal guarantee.

Record [incremental detections and maintenance cost](metrics.md#checker-effectiveness)
alongside the precise property gained. A broken proof is reason to investigate.
Confirm the behavioral difference or explain why an equivalent implementation
needs a new argument.

## Review and retirement

1. Review the independent meaning, examples, exclusions and shared definitions
   before changing the implementation. Follow the [contract version rules](../../spec/README.md).
   Treat a smaller supported population as a scope change, even with a higher pass rate.
2. For a formal claim, require both directions of the stated acceptance rule,
   an executable positive case, a discriminating negative case and a link to
   the actual checker. Preserve an explicit distinction between draft and formal.
3. Run the [pinned build and axiom audit](../../verification/lean/build.sh).
   Review changes to the allowed foundations, theorem list and build bindings.
   The audit checks dependencies of selected theorems. It cannot settle the
   meaning of npm, dpkg or OCI.
4. **Keep** a proof that protects a named invariant at a useful boundary.
   **Extend** it when the next assumption is both consequential and removable.
   **Pause** if failures mostly concern shared semantics or unsupported inputs.
   Address those with external observations first.
5. **Replace or retire** only after replaying retained controls, identifying lost
   guarantees and updating the profile, public claims, packaging and CI together.
   Equivalent fixture scores alone cannot justify keeping a formal label after
   removing a proof.

A review should be able to name one wrong answer the theorem excludes,
one assumption it still makes and one external test that exercises that
assumption.
