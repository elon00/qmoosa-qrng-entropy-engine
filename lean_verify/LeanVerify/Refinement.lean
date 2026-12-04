import LeanVerify.Correctness
namespace LeanVerify
def qmoosa_qrng_entropy_engineInit : ContractState :=
  { owner := 1, pendingOwner := 2, locked := 1, totalSupply := 0, senderBalance := 0 }
example : (qmoosa_qrng_entropy_engineMint qmoosa_qrng_entropy_engineInit 2 (2 * qmoosa_qrng_entropy_engineUnitCostWei)).isSome = true := by decide
example : qmoosa_qrng_entropy_engineMint { qmoosa_qrng_entropy_engineInit with locked := 2 } 1 qmoosa_qrng_entropy_engineUnitCostWei = none := by decide
example : qmoosa_qrng_entropy_engineAcceptOwner qmoosa_qrng_entropy_engineInit 0 = none := by decide
end LeanVerify
