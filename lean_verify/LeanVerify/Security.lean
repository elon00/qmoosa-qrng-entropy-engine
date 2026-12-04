import LeanVerify.Invariants
namespace LeanVerify
theorem qmoosa_qrng_entropy_engine_reentrancy_blocked (st : ContractState) (amt val : Nat)
    (hLock : st.locked != 1) : qmoosa_qrng_entropy_engineMint st amt val = none := by
  simp [qmoosa_qrng_entropy_engineMint, hLock]

theorem qmoosa_qrng_entropy_engine_underpaid_rejected (st : ContractState) (amt val : Nat)
    (hUnder : val < amt * qmoosa_qrng_entropy_engineUnitCostWei) : qmoosa_qrng_entropy_engineMint st amt val = none := by
  unfold qmoosa_qrng_entropy_engineMint
  simp [Nat.not_le_of_lt hUnder]

theorem qmoosa_qrng_entropy_engine_zero_owner_rejected (st : ContractState) :
    qmoosa_qrng_entropy_engineAcceptOwner st 0 = none := by
  simp [qmoosa_qrng_entropy_engineAcceptOwner]
end LeanVerify
