import LeanVerify.Transitions
namespace LeanVerify
def qmoosa_qrng_entropy_engineSupplySafe (st : ContractState) : Prop :=
  st.totalSupply <= qmoosa_qrng_entropy_engineMaxCap ∧ st.senderBalance <= st.totalSupply
end LeanVerify
