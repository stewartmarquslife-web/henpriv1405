/* Disclosure-package stub.
 *
 * The HEN ring-0 patch shellcode (fuzz/hen1405_sc.js) and the HEN/GoldHEN
 * loaders and payloads are intentionally NOT part of this root-only package.
 * They were not exercised by the reported work (env153-155, root=1).
 *
 * routeoob1405.js imports these names at module load time even in root-only
 * mode, so this inert module keeps the root PoC loadable without shipping the
 * unevaluated HEN ring-0 blob. Do not enable hen=1 with this package.
 */
export const HEN_SC_LEN = 0;
export const HEN_SC_SIGIL_PLACEHOLDER = "0000000000000000";
export const HEN_SC_STOCK_FIELDS_PLACEHOLDER = "0000000000000000";
export const HEN_SC_STOCK_SYSCALL_PLACEHOLDER = "0000000000000000";
export const HEN_SC_HENBASE_PLACEHOLDER = "0000000000000000";
export const HEN_SC_HEX = "";
