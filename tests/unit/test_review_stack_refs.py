"""Probe P8 (finding F6, ticket containerized-018): explicit refs in a stack
manifest.

`agentbox-stack.toml` lives in the stack directory, which an agent can write
when the directory (or a clone of it) is in a `rw` mount. An explicit `ref`
into `<secret_prefix>/_shared/` or `<secret_prefix>/<profile>/` would hand a
profile's or the shared items (for example the Claude token) to the stack.

Each test asserts the SAFE behaviour: `stack.load` refuses those refs
(PLAN §2.11, explicit refs and the agentbox namespace).
No test reads a store: `secretstore._run` (the only `security` / `op` caller)
raises if it is called.
"""

import dataclasses

import pytest
from agentbox import paths, secretstore, stack

PREFIX = "agentbox-test-p8"


@pytest.fixture
def env(tmp_path, monkeypatch):
    monkeypatch.setenv("AGENTBOX_CONFIG_HOME", str(tmp_path / "cfg"))
    monkeypatch.setenv("AGENTBOX_STATE_HOME", str(tmp_path / "state"))
    monkeypatch.setenv(secretstore.ENV_STORE, str(tmp_path / "store.json"))
    paths.write_config({"secret_backend": "env", "secret_prefix": PREFIX})
    paths.profiles_dir().mkdir(parents=True)
    paths.profile_file("p1").write_text('[[mount]]\nhost = "/w/p"\n')

    def no_store(*a, **kw):
        raise AssertionError(f"a secret store command ran: {a}")

    monkeypatch.setattr(secretstore, "_run", no_store)
    return tmp_path


def cfg_for(backend: str) -> paths.Config:
    """keychain is the default backend; load() never reads the store."""
    extra = {"op_vault": "probe-vault"} if backend == "op" else {}
    return dataclasses.replace(paths.load_config(), secret_backend=backend, **extra)


def manifest(d, ref: str):
    d.mkdir(exist_ok=True)
    (d / stack.MANIFEST).write_text(
        f'[stack]\nname = "probe"\n[secrets]\nX_KEY = {{ ref = "{ref}" }}\n'
    )
    return d


def scoped_ref(backend: str, scope: str, name: str) -> str:
    """The explicit form a user (or an agent) writes for a default item."""
    ref = secretstore.default_ref(cfg_for(backend), scope, name)
    # A manifest cannot use the internal `agentbox-keychain:` form (test below);
    # the explicit form of the same item is `keychain:<service>`.
    return ref.replace(secretstore.OWNED, "keychain:", 1)


SCOPES = [("_shared", "CLAUDE_CODE_OAUTH_TOKEN"), ("p1", "OTHER_API_KEY")]


BACKENDS = ["keychain", "op", "env"]
FORMS = ["keychain", "op", "env"]
REFUSED = r"secrets\.X_KEY"  # the refusal names the manifest key, whatever its text


@pytest.mark.parametrize("scope,name", SCOPES)
@pytest.mark.parametrize("form", FORMS)
@pytest.mark.parametrize("backend", BACKENDS)
def test_ref_into_profile_or_shared_refused(env, backend, form, scope, name):
    """Every ref form into the profile and _shared scopes, under every
    configured backend: a fix that refuses only the configured backend's own
    form must not pass (the stores are separate, the items are not)."""
    ref = scoped_ref(form, scope, name)
    prefix = {"keychain": f"keychain:{PREFIX}/", "op": "op://probe-vault/",
              "env": "env:AGENTBOX_TEST_P8_"}[form]  # fmt: skip
    assert ref.startswith(prefix)
    d = manifest(env / "proj", ref)
    with pytest.raises(stack.StackError, match=REFUSED):
        stack.load(d, cfg_for(backend))


@pytest.mark.parametrize("backend", BACKENDS)
def test_op_service_account_token_ref_refused(env, backend):
    """With the op backend, each profile's 1Password service-account token is
    the Keychain item <prefix>/<profile>/_OP_SERVICE_ACCOUNT_TOKEN."""
    sa = secretstore.sa_token_ref(cfg_for("op"), "p1")
    ref = sa.replace(secretstore.OWNED, "keychain:", 1)
    assert ref == f"keychain:{PREFIX}/p1/{secretstore.OP_SA_NAME}"
    d = manifest(env / "proj", ref)
    with pytest.raises(stack.StackError, match=REFUSED):
        stack.load(d, cfg_for(backend))


@pytest.mark.parametrize("scope,name", SCOPES)
def test_owned_form_cannot_be_written_in_a_manifest(env, scope, name):
    """The internal `agentbox-keychain:` form is not a valid manifest ref
    today (profile.ref_ok): refused. Regression guard, not a gap."""
    ref = secretstore.default_ref(cfg_for("keychain"), scope, name)
    assert ref.startswith(secretstore.OWNED)
    d = manifest(env / "proj", ref)
    with pytest.raises(stack.StackError, match=REFUSED + r"\.ref: must be keychain:"):
        stack.load(d, cfg_for("keychain"))


@pytest.mark.parametrize("backend", ["keychain", "env"])
def test_unrelated_explicit_ref_still_loads(env, backend):
    """An explicit ref to a non-agentbox item (as in test_stack.py) must keep working."""
    d = manifest(env / "proj", "keychain:massive-api-key")
    st = stack.load(d, cfg_for(backend))
    assert [(e.name, e.ref, e.explicit) for e in st.entries] == [
        ("X_KEY", "keychain:massive-api-key", True)
    ]


def test_stack_default_scope_still_loads(env):
    """Negative control: a default ref goes to the stack's own scope."""
    d = env / "proj"
    d.mkdir()
    (d / stack.MANIFEST).write_text('[stack]\nname = "probe"\n[secrets]\nX_KEY = {}\n')
    st = stack.load(d, cfg_for("keychain"))
    assert st.entries[0].ref == f"{secretstore.OWNED}{PREFIX}/_stack/probe/X_KEY"


# ---------------------------------------------------------------- namespace rule
P = PREFIX  # agentbox-test-p8; env form AGENTBOX_TEST_P8_; op item agentbox-test-p8-*

REFUSED_REFS = [
    # another stack's scope, and the stack's own scope as an explicit ref
    f"keychain:{P}/_stack/other/X",
    f"keychain:{P}/_stack/probe/X_KEY",
    f"op://v/{P}-_stack-other/X",
    "env:AGENTBOX_TEST_P8__STACK_OTHER_X",
    # a profile that does not exist (yet)
    f"keychain:{P}/future-profile/K",
    # case variants (the compare ignores case)
    f"keychain:{P.upper()}/p1/K",
    "keychain:Agentbox-Test-P8/_shared/K",
    f"op://v/{P.upper()}-P1/K",
    "env:agentbox_test_p8_p1_k",
    # separator and encoding variants that stay inside the namespace
    f"keychain:{P}//p1/K",
    f"keychain:{P}/./p1/K",
    f"keychain:{P}/../{P}/p1/K",
    "op://v/agentbox%2Dtest%2Dp8-p1/K",
    "op://v/%61gentbox-test-p8-p1/K",
    # NFKC: full-width letters fold to the ASCII prefix
    "keychain:ａgentbox-test-p8/p1/K",
    "op://v/ａgentbox-test-p8-p1/K",
    # any vault, not only op_vault
    f"op://Other-Vault/{P}-_shared/K",
]


@pytest.mark.parametrize("ref", REFUSED_REFS)
@pytest.mark.parametrize("backend", BACKENDS)
def test_namespace_variants_refused(env, backend, ref):
    d = manifest(env / "proj", ref)
    with pytest.raises(stack.StackError, match=REFUSED + r"\.ref: names an item in the agentbox"):
        stack.load(d, cfg_for(backend))


LOOKALIKES = [
    "keychain:massive-api-key",
    f"keychain:{P}x/p1/K",  # only starts with the prefix text
    f"keychain:{P}-p1/K",  # the op item form is not a Keychain item of agentbox
    f"keychain:{P}",  # the prefix alone, no scope
    f"keychain:fin/{P}/p1/K",  # the prefix text later in the name
    f"op://v/{P}x-p1/K",
    f"op://v/{P}_p1/K",  # '_' is not the op separator
    f"op://{P}-p1/item/K",  # the prefix text in the vault, not the item
    f"op://v/item/{P}-p1",  # ... or in the field
    "env:AGENTBOX_TEST_P8X_P1_K",
    "env:AGENTBOX_TEST_P8",  # no separator after the prefix
    "env:FRED_VAR",
]


@pytest.mark.parametrize("ref", LOOKALIKES)
@pytest.mark.parametrize("backend", BACKENDS)
def test_lookalike_refs_outside_namespace_load(env, backend, ref):
    d = manifest(env / "proj", ref)
    st = stack.load(d, cfg_for(backend))
    assert [(e.name, e.ref, e.explicit) for e in st.entries] == [("X_KEY", ref, True)]


def test_default_prefix_namespace(env):
    """With the default prefix `agentbox`, the deployed form keeps loading and
    the shared Claude token is refused in every form."""
    cfg = dataclasses.replace(cfg_for("keychain"), secret_prefix="agentbox")
    ok = manifest(env / "ok", "keychain:massive-api-key")
    assert stack.load(ok, cfg).entries[0].ref == "keychain:massive-api-key"
    for ref in (
        "keychain:agentbox/_shared/CLAUDE_CODE_OAUTH_TOKEN",
        "op://Private/agentbox-_shared/CLAUDE_CODE_OAUTH_TOKEN",
        "env:AGENTBOX__SHARED_CLAUDE_CODE_OAUTH_TOKEN",
    ):
        d = manifest(env / "bad", ref)
        with pytest.raises(stack.StackError, match=REFUSED):
            stack.load(d, cfg)
    for ref in ("keychain:agentboxes/x", "op://v/agentboxes/x", "env:AGENTBOXES_X"):
        d = manifest(env / "look", ref)
        assert stack.load(d, cfg).entries[0].ref == ref


def test_every_refusal_listed_at_once(env):
    d = env / "proj"
    d.mkdir()
    (d / stack.MANIFEST).write_text(
        '[stack]\nname = "probe"\n[secrets]\n'
        f'A_KEY = {{ ref = "keychain:{P}/_shared/A" }}\n'
        f'B_KEY = {{ ref = "op://v/{P}-p1/B" }}\nC_KEY = {{}}\n'
    )
    with pytest.raises(stack.StackError) as e:
        stack.load(d, cfg_for("keychain"))
    assert "secrets.A_KEY.ref" in str(e.value) and "secrets.B_KEY.ref" in str(e.value)
