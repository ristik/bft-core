import org.unicitylabs.sdk.api.JsonRpcAggregatorClient;

class GatewayCheck {
  public static void main(String[] args) throws Exception {
    var client = new JsonRpcAggregatorClient(args[0]);
    int failures = 0;
    for (int pair = 0; pair < 20; pair++) {
      if (client.getLatestBlockNumber().get() != 42) throw new AssertionError("wrong height");
      try {
        if (client.getLatestBlockNumber().get() != 42) throw new AssertionError("wrong height");
      } catch (java.util.concurrent.ExecutionException error) {
        failures++;
        System.out.println(error.getCause());
      }
    }
    System.out.println(failures + " failures in 20 pairs");
    System.exit(failures == 0 ? 0 : 1);
  }
}
