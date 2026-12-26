use serde_json::{json, Value};
use unicity_token::api::bft::RootTrustBase;
use unicity_token::client::{self, HttpAggregatorClient};
use unicity_token::crypto::signer::{Secp256k1Signer, Signer};
use unicity_token::predicate::builtin::SignaturePredicate;
use unicity_token::transaction::ids::{StateMask, TokenSalt, TokenType};
use unicity_token::transaction::Token;

fn run(args: &[String], result: &mut Value) -> Result<(), String> {
    let base = std::fs::read_to_string("/trust-base.json").map_err(|e| e.to_string())?;
    let trust = match RootTrustBase::from_json(&base) {
        Ok(trust) => trust,
        Err(e) => {
            result["trustError"] = json!(e.to_string());
            return Ok(());
        }
    };
    result["trust"] = json!(trust.epoch.to_string());
    if let Some(previous) = args.get(3) {
        let bytes = hex::decode(previous).map_err(|e| e.to_string())?;
        let token = Token::from_cbor(&bytes).map_err(|e| e.to_string())?;
        match token.verify(&trust) {
            Ok(()) => result["reverified"] = json!(true),
            Err(e) => result["reverifyError"] = json!(e.to_string()),
        }
    }
    let gateway = HttpAggregatorClient::new_insecure_http(&args[1]);
    let alice = Secp256k1Signer::generate().map_err(|e| e.to_string())?;
    let bob = SignaturePredicate::new(
        Secp256k1Signer::generate()
            .map_err(|e| e.to_string())?
            .public_key(),
    );
    let minted = client::mint(
        &gateway,
        &trust,
        trust.network_id,
        &SignaturePredicate::new(alice.public_key()),
        TokenType::random().map_err(|e| e.to_string())?,
        TokenSalt::random().map_err(|e| e.to_string())?,
        None,
        None,
        None,
    )
    .map_err(|e| e.to_string())?;
    result["mint"] = json!(minted
        .genesis()
        .inclusion_proof()
        .unicity_certificate
        .unicity_seal
        .epoch
        .to_string());
    let sent = client::transfer(
        &gateway,
        &trust,
        &minted,
        &bob,
        &alice,
        StateMask::random().map_err(|e| e.to_string())?,
        None,
        None,
    )
    .map_err(|e| e.to_string())?;
    let received = Token::from_cbor(&sent.to_cbor()).map_err(|e| e.to_string())?;
    received.verify(&trust).map_err(|e| e.to_string())?;
    if received.latest_state().1 != bob.to_encoded() {
        return Err("wrong recipient".into());
    }
    let proof = received
        .transactions()
        .last()
        .ok_or("missing transfer")?
        .inclusion_proof();
    result["transfer"] = json!(proof.unicity_certificate.unicity_seal.epoch.to_string());
    result["token"] = json!(hex::encode(received.to_cbor()));
    Ok(())
}

fn main() {
    let mut result = json!({});
    if let Err(e) = run(&std::env::args().collect::<Vec<_>>(), &mut result) {
        result["error"] = json!(e);
    }
    println!("{result}");
}
