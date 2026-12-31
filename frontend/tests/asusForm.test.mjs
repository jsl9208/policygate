import { test } from "node:test";
import assert from "node:assert/strict";
import {
  applyASUSTestResponse,
  buildASUSSavePayload,
  buildASUSTestPayload,
  canSaveASUSForm,
  createEmptyASUSFormState,
  hydrateASUSFormFromResponse,
  resetASUSFormAfterDelete,
  updateASUSFormField,
} from "../src/utils/asusForm.ts";

const hostASavedResponse = {
  configured: true,
  auth_mode: "password",
  host: "10.0.0.1",
  port: 22,
  username: "admin",
  key_source: "pasted",
  key_path: "",
  has_private_key: false,
  key_fingerprint: "",
  has_password: true,
  host_key_trusted: true,
  host_key_fingerprint: "SHA256:HostAOldFingerprint1111",
  router_model: "RT-AX86U_PRO",
  online_count: 8,
  synced_count: 14,
  synced_at: "2026-12-31T00:00:00Z",
  last_error: null,
};

const mismatchResponse = {
  ok: false,
  auth_mode: "password",
  device_count: 0,
  online_count: 0,
  named_count: 0,
  router_model: "",
  latency_ms: 42,
  host_key_saved: false,
  host_key_mismatch: true,
  host_key_fingerprint: "SHA256:HostANewReflashedFP2222",
  old_host_key_fingerprint: "SHA256:HostAOldFingerprint1111",
  sources_present: {
    dhcp_leases: false,
    arp: false,
    clientlist: false,
    wiredclientlist: false,
    allwclientlist: false,
    nmp_cl_json: false,
    nvram: false,
  },
  sample_devices: [],
  error: "华硕路由器 SSH 主机指纹已变更",
};

test("empty ASUS form defaults to key auth, port 22, and username admin", () => {
  const empty = createEmptyASUSFormState();
  assert.equal(empty.authMode, "key");
  assert.equal(empty.port, "22");
  assert.equal(empty.username, "admin");
  assert.equal(empty.keySource, "pasted");
  assert.equal(empty.routerModel, "");
  assert.equal(empty.onlineCount, 0);
});

test("refreshing or restoring clears draft credentials, visibility, trust flags, and test output", () => {
  let state = hydrateASUSFormFromResponse(hostASavedResponse);
  assert.equal(state.routerModel, "RT-AX86U_PRO");
  assert.equal(state.onlineCount, 8);

  state = updateASUSFormField(state, { host: "10.0.0.2", password: "HostB-Draft-Password!", showPassword: true });
  state = applyASUSTestResponse(state, mismatchResponse);
  state = updateASUSFormField(state, { resetHostKey: true });
  assert.equal(state.password, "HostB-Draft-Password!");
  assert.equal(state.showPassword, true);
  assert.equal(state.resetHostKey, true);
  assert.equal(state.mismatchFingerprint, "SHA256:HostANewReflashedFP2222");

  const refreshed = hydrateASUSFormFromResponse(hostASavedResponse);
  assert.equal(refreshed.host, "10.0.0.1");
  assert.equal(refreshed.password, "");
  assert.equal(refreshed.privateKey, "");
  assert.equal(refreshed.showPassword, false);
  assert.equal(refreshed.resetHostKey, false);
  assert.equal(refreshed.mismatchFingerprint, "");
  assert.equal(refreshed.mismatchOldFingerprint, "");
  assert.equal(refreshed.testRes, null);

  const built = buildASUSTestPayload(refreshed);
  assert.equal(built.error, undefined);
  assert.equal(built.payload.host, "10.0.0.1");
  assert.equal(built.payload.username, "admin");
  assert.equal(built.payload.password, undefined);
  assert.equal(built.payload.use_saved_password, true);
  assert.equal(built.payload.reset_host_key, undefined);
  assert.equal(built.payload.expected_host_key_fingerprint, undefined);
});

test("changing host, port, username, authMode, or keySource clears mismatch, resetHostKey, and testRes", () => {
  const armed = () => {
    let s = hydrateASUSFormFromResponse(hostASavedResponse);
    s = applyASUSTestResponse(s, mismatchResponse);
    s = updateASUSFormField(s, { resetHostKey: true });
    assert.equal(s.resetHostKey, true);
    assert.equal(s.mismatchFingerprint, "SHA256:HostANewReflashedFP2222");
    assert.ok(s.testRes);
    return s;
  };

  for (const patch of [
    { host: "10.0.0.99" },
    { port: "2222" },
    { username: "asusadmin" },
    { authMode: "key" },
    { keySource: "managed" },
  ]) {
    const next = updateASUSFormField(armed(), patch);
    assert.equal(next.resetHostKey, false, `resetHostKey must clear on ${JSON.stringify(patch)}`);
    assert.equal(next.mismatchFingerprint, "", `mismatchFingerprint must clear on ${JSON.stringify(patch)}`);
    assert.equal(next.mismatchOldFingerprint, "", `mismatchOldFingerprint must clear on ${JSON.stringify(patch)}`);
    assert.equal(next.testRes, null, `testRes must clear on ${JSON.stringify(patch)}`);
  }

  const empty = createEmptyASUSFormState();
  const attempted = updateASUSFormField(empty, { resetHostKey: true });
  assert.equal(attempted.resetHostKey, false);
});

test("re-trust payloads bind reset_host_key to expected_host_key_fingerprint and clear after completion", () => {
  let state = hydrateASUSFormFromResponse(hostASavedResponse);
  state = applyASUSTestResponse(state, mismatchResponse);
  assert.equal(state.resetHostKey, false);
  assert.equal(state.mismatchFingerprint, "SHA256:HostANewReflashedFP2222");
  assert.equal(state.mismatchOldFingerprint, "SHA256:HostAOldFingerprint1111");

  state = updateASUSFormField(state, { resetHostKey: true });

  const testBuilt = buildASUSTestPayload(state);
  assert.equal(testBuilt.error, undefined);
  assert.equal(testBuilt.payload.reset_host_key, true);
  assert.equal(testBuilt.payload.expected_host_key_fingerprint, "SHA256:HostANewReflashedFP2222");

  const saveBuilt = buildASUSSavePayload(state);
  assert.equal(saveBuilt.error, undefined);
  assert.equal(saveBuilt.payload.reset_host_key, true);
  assert.equal(saveBuilt.payload.expected_host_key_fingerprint, "SHA256:HostANewReflashedFP2222");

  const secondMismatch = applyASUSTestResponse(state, {
    ...mismatchResponse,
    host_key_fingerprint: "SHA256:ThirdKeyFingerprint3333",
  });
  assert.equal(secondMismatch.resetHostKey, false);
  assert.equal(secondMismatch.mismatchFingerprint, "SHA256:ThirdKeyFingerprint3333");

  const okState = applyASUSTestResponse(state, {
    ok: true,
    auth_mode: "password",
    device_count: 5,
    online_count: 3,
    named_count: 4,
    router_model: "RT-AX86U_PRO",
    latency_ms: 55,
    host_key_saved: true,
    host_key_mismatch: false,
    host_key_fingerprint: "SHA256:HostANewReflashedFP2222",
    sources_present: {
      dhcp_leases: true,
      arp: true,
      clientlist: true,
      wiredclientlist: true,
      allwclientlist: true,
      nmp_cl_json: true,
      nvram: true,
    },
    sample_devices: [],
    error: null,
  });
  assert.equal(okState.resetHostKey, false);
  assert.equal(okState.mismatchFingerprint, "");
  assert.equal(okState.hostKeyTrusted, true);
  assert.equal(okState.hostKeyFingerprint, "SHA256:HostANewReflashedFP2222");

  const deleted = resetASUSFormAfterDelete({ configured: false });
  assert.equal(deleted.configured, false);
  assert.equal(deleted.host, "");
  assert.equal(deleted.username, "admin");
  assert.equal(deleted.password, "");
  assert.equal(deleted.routerModel, "");
  assert.equal(deleted.onlineCount, 0);
  assert.equal(deleted.testRes, null);
});

test("wizardMode preserves existing managed/path key source when left blank and switches to pasted on new key", () => {
  const managedState = hydrateASUSFormFromResponse({
    ...hostASavedResponse,
    auth_mode: "key",
    key_source: "managed",
    key_path: "",
    has_private_key: true,
    has_password: false,
  });

  assert.equal(canSaveASUSForm(managedState, { hasManagedKey: true, wizardMode: true }), true);
  const managedTest = buildASUSTestPayload(managedState, { wizardMode: true });
  assert.equal(managedTest.payload.key_source, "managed");
  assert.equal(managedTest.payload.use_saved_private_key, undefined);
  const managedSave = buildASUSSavePayload(managedState, { hasManagedKey: true, wizardMode: true });
  assert.equal(managedSave.payload.key_source, "managed");

  const pathState = hydrateASUSFormFromResponse({
    ...hostASavedResponse,
    auth_mode: "key",
    key_source: "path",
    key_path: "/secrets/asus_ro_key",
    has_private_key: true,
    has_password: false,
  });
  assert.equal(canSaveASUSForm(pathState, { wizardMode: true }), true);
  const pathTest = buildASUSTestPayload(pathState, { wizardMode: true });
  assert.equal(pathTest.payload.key_source, "path");
  assert.equal(pathTest.payload.key_path, "/secrets/asus_ro_key");
  const pathSave = buildASUSSavePayload(pathState, { wizardMode: true });
  assert.equal(pathSave.payload.key_source, "path");
  assert.equal(pathSave.payload.key_path, "/secrets/asus_ro_key");

  const pastedOverride = updateASUSFormField(pathState, {
    privateKey: "-----BEGIN OPENSSH PRIVATE KEY-----\nDEMO\n-----END OPENSSH PRIVATE KEY-----",
  });
  const overrideSave = buildASUSSavePayload(pastedOverride, { wizardMode: true });
  assert.equal(overrideSave.payload.key_source, "pasted");
  assert.equal(overrideSave.payload.key_path, undefined);
  assert.ok(overrideSave.payload.private_key.includes("BEGIN OPENSSH PRIVATE KEY"));
});
