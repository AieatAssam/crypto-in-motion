# Chapter specs

One file per chapter task, written by the session that built the reference implementation, read by the session that builds the scenes.

Each spec contains, per scene: the one idea, the toy parameters and why, the exact trace steps (field names and which `src/crypto` call produces each), what to draw and with which role, caption examples, the live check, and the exact `claims.yaml` entries (ID, wording, evidence type, pointer). Claims are only added to `claims.yaml` by the scene task, because the gate rejects entries that no scene shows.
