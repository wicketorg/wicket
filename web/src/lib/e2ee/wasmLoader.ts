import initWasm, {
  build_contact_nickname_aad,
  build_dr_aad,
  build_group_name_aad,
  build_pqxdh_ikm,
  build_pqxdh_info,
  build_prf_wrap_aad,
  build_ratchet_state_aad,
  build_sk_aad,
  build_sk_sig_transcript,
  build_vault_aad,
  check_meta_key_version_monotonic,
  compute_accepted_init_fingerprint,
  compute_owner_identity_id,
  compute_server_key_id,
  decode_dr_init_header,
  decode_group_meta_body_bytes,
  decode_sk_dist_body_bytes,
  decrypt_group_name,
  derive_pairing_sas,
  encode_dr_init_header,
  encode_group_meta_body_bytes,
  encode_sk_dist_body_bytes,
  encrypt_group_name,
  generate_pairing_ephemeral_keypair,
  is_supported_version,
  pad_inner_plaintext,
  peek_group_name_version,
  pqxdh_initiate,
  pqxdh_respond,
  protocol_version,
  seal_pairing_master_key,
  should_keep_initiator_session,
  should_rotate_sender_key,
  sign_onetime_prekey,
  unpad_inner_plaintext,
  unseal_pairing_master_key,
  verify_onetime_prekey,
  verify_owner_e2ee_binding,
  verify_signed_envelope,
  verify_signed_prekey,
  WasmDoubleRatchet,
  WasmSenderKey,
  WasmSenderKeyReceiverStore,
} from "./wasm/wicket_crypto_core.js";
import wasmUrl from "./wasm/wicket_crypto_core_bg.wasm?url";

export type CryptoCoreWasm = ReturnType<typeof buildBindings>;

export type WasmLoaderState =
  | { readonly phase: "unloaded" }
  | { readonly phase: "loading"; readonly promise: Promise<CryptoCoreWasm> }
  | { readonly phase: "ready"; readonly wasm: CryptoCoreWasm }
  | { readonly phase: "failed"; readonly error: unknown };

let loaderState: WasmLoaderState = { phase: "unloaded" };

function isNodeRuntime(): boolean {
  return typeof process !== "undefined" && Boolean(process.versions?.node);
}

async function initModule(): Promise<void> {
  if (isNodeRuntime()) {
    const nodeFs = "node:fs";
    const { readFileSync } = (await import(
      /* @vite-ignore */ nodeFs
    )) as typeof import("node:fs");
    const url = new URL("./wasm/wicket_crypto_core_bg.wasm", import.meta.url);
    const target =
      url.protocol === "file:" ? url : `${process.cwd()}${url.pathname}`;
    await initWasm({ module_or_path: readFileSync(target) });
    return;
  }
  await initWasm({ module_or_path: wasmUrl });
}

function buildBindings() {
  return {
    protocolVersion: () => protocol_version(),
    isSupportedVersion: (version: number) => is_supported_version(version),
    computeServerKeyId: compute_server_key_id,
    computeOwnerIdentityId: compute_owner_identity_id,
    verifyOwnerE2EEBinding: verify_owner_e2ee_binding,
    verifySignedPreKey: verify_signed_prekey,
    signOneTimePreKey: sign_onetime_prekey,
    verifyOneTimePreKey: verify_onetime_prekey,
    verifySignedEnvelope: verify_signed_envelope,
    buildDrAad: build_dr_aad,
    buildSkAad: build_sk_aad,
    buildSkSigTranscript: build_sk_sig_transcript,
    buildGroupNameAad: build_group_name_aad,
    buildVaultAad: build_vault_aad,
    buildRatchetStateAad: build_ratchet_state_aad,
    buildContactNicknameAad: build_contact_nickname_aad,
    buildPrfWrapAad: build_prf_wrap_aad,
    buildPqxdhIkm: build_pqxdh_ikm,
    buildPqxdhInfo: build_pqxdh_info,
    computeAcceptedInitFingerprint: compute_accepted_init_fingerprint,
    shouldKeepInitiatorSession: should_keep_initiator_session,
    padInnerPlaintext: pad_inner_plaintext,
    unpadInnerPlaintext: unpad_inner_plaintext,
    pqxdhInitiate: pqxdh_initiate,
    pqxdhRespond: pqxdh_respond,
    encodeDrInitHeader: encode_dr_init_header,
    decodeDrInitHeader: decode_dr_init_header,
    shouldRotateSenderKey: should_rotate_sender_key,
    checkMetaKeyVersionMonotonic: check_meta_key_version_monotonic,
    encodeSkDistBodyBytes: encode_sk_dist_body_bytes,
    decodeSkDistBodyBytes: decode_sk_dist_body_bytes,
    encodeGroupMetaBodyBytes: encode_group_meta_body_bytes,
    decodeGroupMetaBodyBytes: decode_group_meta_body_bytes,
    encryptGroupName: encrypt_group_name,
    decryptGroupName: decrypt_group_name,
    derivePairingSas: derive_pairing_sas,
    generatePairingEphemeralKeypair: generate_pairing_ephemeral_keypair,
    sealPairingMasterKey: seal_pairing_master_key,
    unsealPairingMasterKey: unseal_pairing_master_key,
    peekGroupNameVersion: peek_group_name_version,
    WasmDoubleRatchet,
    WasmSenderKey,
    WasmSenderKeyReceiverStore,
  };
}

export function getWasmLoaderState(): WasmLoaderState {
  return loaderState;
}

export function isCryptoCoreWasmReady(): boolean {
  return loaderState.phase === "ready";
}

export function loadCryptoCoreWasm(): Promise<CryptoCoreWasm> {
  switch (loaderState.phase) {
    case "ready":
      return Promise.resolve(loaderState.wasm);
    case "loading":
      return loaderState.promise;
    case "unloaded":
    case "failed": {
      const promise = initModule()
        .then(() => {
          const wasm = buildBindings();
          loaderState = { phase: "ready", wasm };
          return wasm;
        })
        .catch((err: unknown) => {
          loaderState = { phase: "failed", error: err };
          console.warn(
            "[wasmLoader] crypto-core WASM initialization failed:",
            err,
          );
          throw err;
        });
      loaderState = { phase: "loading", promise };
      return promise;
    }
  }
}

export function getCryptoCoreWasm(): CryptoCoreWasm {
  switch (loaderState.phase) {
    case "ready":
      return loaderState.wasm;
    case "unloaded":
      throw new Error(
        "crypto-core WASM is not initialized (state: unloaded); call await loadCryptoCoreWasm() first",
      );
    case "loading":
      throw new Error(
        "crypto-core WASM is still loading (state: loading); await loadCryptoCoreWasm() before calling getCryptoCoreWasm()",
      );
    case "failed":
      throw new Error(
        "crypto-core WASM failed to initialize (state: failed); retry with await loadCryptoCoreWasm()",
        { cause: loaderState.error },
      );
  }
}
