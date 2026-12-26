# BlackFox Profile Builder v1.0.1

This maintenance release addresses the hollow and rounded section revolve issue reported by Marco Sumari Tellez in IngeTrazo 0.6.6.

- Adjustable **Axis clearance (mm)** from the nearest section boundary to the selected axis; positive gaps are suggested for hollow and rounded profiles near the axis.
- Zero retains valid previous placements. Non-manifold or collapsed solids are rejected with an actionable message, without silently enlarging the gap.
- Signed sweep angles permit either rotational direction; full revolutions preserve inward cavity winding.
- Geometry regression tests compare measured native solid volume with the faceted analytic volume, inspect edge and vertex topology, and cover both selected and picked axes, undo, cancellation, and save/reopen.

The public section catalog remains unchanged: **10,531 documented profiles across 83 libraries**. Source attributions and licence notices are unchanged.
