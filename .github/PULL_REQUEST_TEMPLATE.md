## Summary

Describe the changes and motivation concisely.

## Verification

- [ ] Release build (`-DOMARCHYKIT_ALLOW_SQLITE3_DEV_FALLBACK=OFF`) and `ctest --output-on-failure` pass
- [ ] ASan + UBSan build (`-DOMARCHYKIT_SANITIZERS=ON`) and `ctest --output-on-failure` pass
- [ ] `python3 spec/vectors/verify_vectors.py` passes
- [ ] `cmake --build build --target omarchy_kit_ui_qml_qmllint` passes (if QML/UI touched)
- [ ] Headless targets (`omarchy-meshd`, `OmarchyKit::AgentMesh`) remain free of `Qt6::Gui` / `Qt6::Quick` linkage
- [ ] Any new files are covered by `REUSE.toml` / MIT SPDX headers
