# Classical KERI control

Run from the package root.

```sh
sh reproduce.sh keri
```

The container digest comes from the [QVI Witness entry](https://github.com/GLEIF-IT/qvi-software/blob/d8ca6822fc9e79cb4b88011dd104c2310eb117e4/docs/recommended_versions.json#L51-L59). The run script pins the OCI image index, mounts only this directory read-only and invokes Python with networking disabled. An initial pull requires a connection to Docker Hub.

As a second path, install libsodium through the appropriate system package manager, then use a clean CPython 3.12 environment.

```sh
python3.12 -m venv .venv
.venv/bin/python -m pip install --require-hashes -r keri/requirements.txt
.venv/bin/python keri/replay.py > wheel-result.json
cmp results/classical.json wheel-result.json
python3 tests/bridge.py wheel-result.json results/masks.tsv
```

The [release](https://github.com/GLEIF-IT/keripy/releases/tag/v1.2.17) and [PyPI package](https://pypi.org/project/gleif-keri/1.2.17/) are named `gleif-keri`. The release wheel digest is `5d0ee816794cd4af99117669061552caefc9aae0ad6eba2b294182a6d8b7de2a`. Our local run used CPython 3.12.16, libsodium 1.0.23, and the pinned packages on macOS arm64. The same assertions ran with the QVI Witness image on Linux arm64. Python emitted two upstream invalid-escape SyntaxWarnings on first import. Both processes exited successfully. Only standard output was compared. The reference JSON digest is `0496614558963b68c66f69c3fff5a106babbbe816d8ad519f729b9839d763478`.

[The input](classical.json) contains the three serialized public events, public keys and indexed signature attachments. No external identifiers are looked up. The script checks the key indices and the classical signatures, tries seven nonempty signer subsets on fresh stores, restores the accepted key state, tests four partial deliveries and parses accepted event streams into clean stores. The state comparison includes the event identifier, sequence, current keys, next digests and both thresholds. Local ingestion timestamps are deliberately excluded.

To generate a different test instance with fresh test keys, run `python keri/replay.py --generate NEW_FILE` inside the Python environment. The generator refuses to overwrite an existing file. Use a disposable copy of this directory to substitute that file for `classical.json` and invoke `replay.py` directly. Event identifiers and file hashes will change.

The two environments exercise one KERIpy release. The bridge compares only the same seven signer subsets at equivalent thresholds. The other model uses different keys, a different representation and an additional component per signer.

## Cross-version run

Keep the two Python environments separate because the distributions both import as `keri`. Start from the 1.2.17 environment above. In a second clean environment install the versioned [upstream 1.3.6 source distribution](https://pypi.org/project/keri/1.3.6/) with the same system libsodium. Its source archive SHA-256 is `ed11d636effe1f3ac2a4fc6d5fb6be8d520aebf7951294b9d6801185ff3d230f`.

```sh
python3.12 -m venv .upstream
.upstream/bin/python -m pip install --require-hashes -r keri/upstream.txt
.venv/bin/python keri/cross.py .venv/bin/python .upstream/bin/python > versions.json
cmp results/keri-versions.json versions.json
```

The two producer files are [classical.json](classical.json) from gleif-keri 1.2.17 and [upstream.json](upstream.json) from keri 1.3.6. In each environment the file was created with the same generation routine and fresh disposable keys. For each fixed file, [cross.py](cross.py) runs both readers and compares all JSON fields except the reader version. The normalized digest uses compact, sorted-key JSON in UTF-8 after removing that field. The full output digest includes it. The [record](../results/keri-versions.json) is keyed by producer and reader. Readers use the same application script. This is a version check within one family. No production QVI or independent testing organization was involved.

The Docker command in the first section reads both inputs using the 1.2.17 image. It does not install the upstream reader. To run only the newer producer's log through the image, use `sh keri/run-container.sh --upstream-input`.
