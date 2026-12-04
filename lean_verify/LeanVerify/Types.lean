-- Grounded in qmoosa-qrng-entropy-engine (contracts/core/BaseDappContract.sol, contracts/interfaces/IBaseDapp.sol, test/BaseDappContract.t.sol, tests/reality_check_harness.py)
namespace LeanVerify
def qmoosa_qrng_entropy_engineUnitCostWei : Nat := 100000
def qmoosa_qrng_entropy_engineMaxCap : Nat := 10000
def qmoosa_qrng_entropy_engineDecimals : Nat := 18
inductive QmoosaQrngEntropyEngineErr where
  | ok | unauthorized | reentrancyDetected | zeroAddress | underpaid | capExceeded
  deriving Repr, DecidableEq
end LeanVerify
