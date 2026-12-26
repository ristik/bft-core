package acceptance;

import com.fasterxml.jackson.databind.ObjectMapper;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Arrays;
import java.util.HexFormat;
import java.util.LinkedHashMap;
import java.util.Map;
import org.unicitylabs.sdk.StateTransitionClient;
import org.unicitylabs.sdk.api.*;
import org.unicitylabs.sdk.api.bft.RootTrustBase;
import org.unicitylabs.sdk.crypto.secp256k1.SigningService;
import org.unicitylabs.sdk.predicate.builtin.SignaturePredicate;
import org.unicitylabs.sdk.predicate.builtin.SignaturePredicateUnlockScript;
import org.unicitylabs.sdk.predicate.verification.PredicateVerifierService;
import org.unicitylabs.sdk.transaction.*;
import org.unicitylabs.sdk.transaction.verification.*;
import org.unicitylabs.sdk.util.verification.VerificationStatus;

public class SdkClient {
    private final Map<String, Object> result = new LinkedHashMap<>();
    private final ObjectMapper json = new ObjectMapper();
    private final HexFormat hex = HexFormat.of();
    private final PredicateVerifierService predicates = PredicateVerifierService.create();
    private StateTransitionClient client;
    private VerificationContext context;
    private String epoch;

    private Token receive(byte[] bytes) throws Exception {
        Token token = Token.fromCbor(bytes);
        if (token.verify(context).getStatus() != VerificationStatus.OK) {
            throw new IllegalStateException("receiver verification failed");
        }
        return token;
    }

    private InclusionProof proof(String step, Transaction tx, CertificationData data) throws Exception {
        if (client.submitCertificationRequest(data).get().getStatus() != CertificationStatus.SUCCESS) {
            throw new IllegalStateException("submission failed");
        }
        result.put(step, "submitted");
        StateId id = StateId.fromTransaction(tx);
        for (int attempt = 0; attempt < 90; attempt++) {
            InclusionProof proof = client.getInclusionProof(id).get().getInclusionProof();
            if (proof != null) {
                String observed = Long.toString(proof.getUnicityCertificate().getUnicitySeal().getEpoch());
                result.put(step, observed);
                if (!epoch.equals(observed)) throw new IllegalStateException("unexpected seal epoch");
                return proof;
            }
            Thread.sleep(1000);
        }
        throw new IllegalStateException("inclusion proof timeout");
    }

    private void run(String[] args) throws Exception {
        client = new StateTransitionClient(new JsonRpcAggregatorClient(args[0]));
        epoch = args[1];
        String base = Files.readString(Path.of("/trust-base.json"));
        try {
            RootTrustBase trust = RootTrustBase.fromJson(base);
            context = new VerificationContext(trust, predicates, new MintJustificationVerifierService(),
                    new TokenIssuanceVerifierService(false));
            result.put("trust", Long.toString(trust.getEpoch()));
            if (args.length > 2) {
                receive(hex.parseHex(args[2]));
                result.put("reverified", true);
            }
        } catch (Exception e) {
            Throwable cause = e;
            while (cause.getCause() != null) cause = cause.getCause();
            result.put(context == null ? "trustError" : "reverifyError", cause.toString());
        }

        SigningService alice = SigningService.generate();
        SignaturePredicate bob = SignaturePredicate.fromSigningService(SigningService.generate());
        NetworkId network = NetworkId.fromId(json.readTree(base).get("networkId").shortValue());
        MintTransaction mint = MintTransaction.builder(network, SignaturePredicate.fromSigningService(alice))
                .tokenType(TokenType.generate()).salt(TokenSalt.generate()).build();
        InclusionProof first = proof("mint", mint, CertificationData.fromMintTransaction(mint));
        // Preserve the submission and decoded seal even when the SDK rejects the release trust base.
        if (context == null) return;
        RootTrustBase trust = context.getTrustBase();
        Token token = receive(Token.mint(mint.toCertifiedTransaction(trust, predicates, first), context).toCbor());
        TransferTransaction transfer = TransferTransaction.create(token, bob, StateMask.generate(), null);
        var unlock = SignaturePredicateUnlockScript.create(transfer, alice);
        InclusionProof second = proof("transfer", transfer, CertificationData.fromTransaction(transfer, unlock));
        Token received = receive(token.transfer(transfer.toCertifiedTransaction(trust, predicates, second), context).toCbor());
        byte[] recipient = SignaturePredicate.fromPredicate(received.getLatestTransaction().getRecipient()).getPublicKey();
        if (!Arrays.equals(recipient, bob.getPublicKey())) throw new IllegalStateException("wrong recipient");
        result.put("token", hex.formatHex(received.toCbor()));
    }

    public static void main(String[] args) throws Exception {
        SdkClient sdk = new SdkClient();
        try {
            sdk.run(args);
        } catch (Exception e) {
            sdk.result.put("error", e.toString());
        }
        System.out.println(sdk.json.writeValueAsString(sdk.result));
    }
}
