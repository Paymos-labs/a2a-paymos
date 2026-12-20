import assert from "node:assert/strict";
import { createServer } from "node:http";
import test from "node:test";
import {
  formatMinorAmount,
  isValidPaymosChainId,
  PAYMOS_DEPOSIT_NETWORKS,
  PAYMOS_FIAT_CURRENCIES,
  PAYMOS_NON_EVM_CHAIN_IDS,
  PAYMOS_STABLECOINS,
  PAYMOS_WITHDRAWAL_NETWORKS,
  parseDecimalAmount,
} from "../dist/esm/catalog.js";
import {
  assertValidExternalOrderId,
  createPaymosClient,
  normalizeInvoiceProducts,
  sanitizePaymosInvoiceState,
} from "../dist/esm/client.js";
import { createPaymentRequirement } from "../dist/esm/flows.js";

test("Paymos catalog enforces exact assets, 45 fiats (0/2/3dp), 13 vs 11 networks, and signed non-EVM chain_ids", () => {
  assert.equal(PAYMOS_STABLECOINS.length, 4);
  assert.equal(PAYMOS_FIAT_CURRENCIES.length, 45);
  assert.equal(PAYMOS_DEPOSIT_NETWORKS.length, 13);
  assert.equal(PAYMOS_WITHDRAWAL_NETWORKS.length, 11);

  assert.equal(formatMinorAmount(1000, "JPY"), "1000");
  assert.equal(formatMinorAmount(1234, "KWD"), "1.234");
  assert.equal(formatMinorAmount(1234, "BHD"), "1.234");
  assert.equal(formatMinorAmount(2550, "USD"), "25.50");
  assert.equal(formatMinorAmount(123456n, "XAUT"), "0.123456");

  assert.equal(parseDecimalAmount("100", "JPY").valid, true);
  assert.equal(parseDecimalAmount("100.5", "JPY").valid, false);
  assert.equal(parseDecimalAmount("1.234", "KWD").valid, true);
  assert.equal(parseDecimalAmount("1.2345", "KWD").valid, false);
  assert.equal(parseDecimalAmount("10.50", "USDT").valid, true);
  assert.equal(parseDecimalAmount("10.505", "USDT").valid, false);
  assert.equal(parseDecimalAmount("0.123456", "XAUT").valid, true);
  assert.equal(parseDecimalAmount("0.1234567", "XAUT").valid, false);

  for (const chainId of Object.values(PAYMOS_NON_EVM_CHAIN_IDS)) {
    assert.equal(isValidPaymosChainId(chainId), true);
  }
  assert.equal(isValidPaymosChainId(1), true);
  assert.equal(isValidPaymosChainId(8453), true);
  assert.equal(isValidPaymosChainId(-999), false);
  assert.equal(isValidPaymosChainId(0), false);
});

test("domain validators enforce case-sensitive ordinal wgt_ ban, fiat+network ban, fee bounds, and products[] rules", () => {
  // Case-sensitive ordinal `wgt_` ban while allowing `WGT_*`
  assert.throws(() => assertValidExternalOrderId("wgt_reserved_1", 128, true), /wgt_/);
  assert.equal(assertValidExternalOrderId("WGT_ALLOWED_1", 128, true), "WGT_ALLOWED_1");
  assert.equal(assertValidExternalOrderId("Wgt_Mixed_1", 128, true), "Wgt_Mixed_1");
  assert.throws(() => assertValidExternalOrderId("a".repeat(129), 128, true), /<= 128/);

  // Fiat + network forbidden
  assert.throws(
    () =>
      createPaymentRequirement({
        project_id: "prj_1",
        amount: "10.00",
        currency: "USD",
        network: "TRC20",
        external_order_id: "ord_1",
      }),
    /fiat/i,
  );

  // Crypto + network allowed
  const cryptoReq = createPaymentRequirement({
    project_id: "prj_1",
    amount: "0.005000",
    currency: "XAUT",
    network: "ERC20",
    external_order_id: "WGT_GOLD_1",
    customer_fee_percent: 0,
  });
  assert.equal(cryptoReq.network, "ERC20");
  assert.equal(cryptoReq.external_order_id, "WGT_GOLD_1");

  // Strict integer customer_fee_percent 0..100
  assert.throws(
    () =>
      createPaymentRequirement({
        project_id: "prj_1",
        amount: "10.00",
        currency: "USD",
        external_order_id: "ord_fee_float",
        customer_fee_percent: 12.5,
      }),
    /integer between 0 and 100/i,
  );
  assert.throws(
    () =>
      createPaymentRequirement({
        project_id: "prj_1",
        amount: "10.00",
        currency: "USD",
        external_order_id: "ord_fee_over",
        customer_fee_percent: 101,
      }),
    /integer between 0 and 100/i,
  );

  // products[] 1..50, trimmed description <= 2000 omitting whitespace-only/null, unit_amount allows "0"/"0.00" up to 18dp
  const products = normalizeInvoiceProducts(
    [
      { title: "  Free Trial  ", description: "   ", quantity: 1, unit_amount: "0" },
      { title: "Zero Cent Line", description: null, quantity: 2, unit_amount: "0.00" },
      {
        title: "Micro Token",
        description: "  trimmed desc  ",
        quantity: 3,
        unit_amount: "0.000000000000000001",
      },
    ],
    "USD",
  );
  assert.equal(products?.length, 3);
  assert.equal(products?.at(0)?.title, "Free Trial");
  assert.equal("description" in (products?.at(0) ?? {}), false);
  assert.equal("description" in (products?.at(1) ?? {}), false);
  assert.equal(products?.at(1)?.unit_amount, "0.00");
  assert.equal(products?.at(2)?.description, "trimmed desc");

  assert.throws(() => normalizeInvoiceProducts([], "USD"), /1 and 50/);
  assert.throws(
    () =>
      normalizeInvoiceProducts(
        [{ title: "Too long", description: "x".repeat(2001), quantity: 1, unit_amount: "1.00" }],
        "USD",
      ),
    /2000/,
  );

  // Signed non-EVM chain_id preserved in sanitized invoice state
  const tonInv = sanitizePaymosInvoiceState({
    invoice_id: "inv_ton_1",
    status: "awaiting_payment",
    is_final: false,
    is_test: true,
    payment_url: "https://pay.paymos.io/i/inv_ton_1",
    payment: {
      network: "TON",
      currency: "USDT",
      chain_id: -239,
      expected: "10.50",
    },
  });
  assert.equal(tonInv.payment?.chain_id, -239);
});

test("live PaymosClient enforces signing, unsigned /v1/time, cancel reason, top-level balances array, refund guards, and confirmed_from deposit feed binding", async () => {
  const seenRequests = [];

  const server = createServer((req, res) => {
    const chunks = [];
    req.on("data", (c) => chunks.push(c));
    req.on("end", () => {
      const bodyStr = Buffer.concat(chunks).toString("utf8");
      seenRequests.push({
        method: req.method,
        url: req.url,
        headers: { ...req.headers },
        body: bodyStr,
      });

      res.setHeader("Content-Type", "application/json; charset=utf-8");

      if (req.method === "GET" && req.url === "/v1/time") {
        res.end(JSON.stringify({ server_time: 1700000123 }));
        return;
      }
      if (req.method === "GET" && req.url === "/v1/balances") {
        res.end(
          JSON.stringify([
            { currency: "USDT", available: "120.50" },
            { currency: "XAUT", available: "0.050000" },
          ]),
        );
        return;
      }
      if (req.method === "POST" && req.url === "/v1/invoices") {
        res.statusCode = 201;
        res.end(
          JSON.stringify({
            invoice_id: "inv_live_mock_1",
            project_id: "prj_mock_1",
            status: "awaiting_client",
            is_final: false,
            is_test: true,
            payment_url: "https://checkout.paymos.io/invoice/inv_live_mock_1",
            created_at: 1700000000,
            updated_at: 1700000000,
          }),
        );
        return;
      }
      if (req.method === "POST" && req.url === "/v1/invoices/inv_live_mock_1/cancel") {
        res.end(
          JSON.stringify({
            invoice_id: "inv_live_mock_1",
            project_id: "prj_mock_1",
            status: "cancelled",
            is_final: true,
            is_test: true,
            payment_url: "https://checkout.paymos.io/invoice/inv_live_mock_1",
            created_at: 1700000000,
            updated_at: 1700000010,
          }),
        );
        return;
      }
      if (req.method === "POST" && req.url === "/v1/refunds") {
        res.statusCode = 201;
        res.end(
          JSON.stringify({
            withdrawal_id: "wdr_ref_1",
            invoice_id: "inv_live_mock_1",
            mode: "full",
            amount: "10.00",
            currency: "USDT",
            network: "TRC20",
            status: "created",
            first_sender: "T9yD14Nj9j7xAB4dbGeiX9h8unkKHxuWwb",
            created_at: 1700000020,
            type: "refund",
            project_id: "prj_mock_1",
            is_test: true,
          }),
        );
        return;
      }
      if (req.method === "POST" && req.url === "/v1/payment-channels") {
        res.statusCode = 201;
        res.end(
          JSON.stringify({
            id: "pch_1",
            project_id: "prj_mock_1",
            external_id: "agent-user-1",
            status: "active",
            is_accepting_payments: true,
            is_fully_provisioned: true,
            is_test: true,
            applied_fee_percent: 1,
            customer_fee_percent: 0,
            networks: [
              {
                network: "TON",
                status: "active",
                address: "UQDKbjIcfM6ezt8KjKJJLshZJJSqX7XOA4ff-W72r5gqPuwA",
                tokens: [{ symbol: "USDT", minimum_deposit: "1.00" }],
              },
            ],
            created_at: 1700000000,
            updated_at: 1700000000,
          }),
        );
        return;
      }
      if (req.method === "GET" && req.url?.startsWith("/v1/payment-channel-deposits")) {
        const parsedUrl = new URL(req.url, "http://127.0.0.1");
        const cursor = parsedUrl.searchParams.get("cursor");
        res.end(
          JSON.stringify({
            items: [
              {
                id: cursor ? "pcd_2" : "pcd_1",
                status: "confirmed",
                is_final: true,
                is_test: true,
                currency: "USDT",
                network: "TON",
                chain_id: -239,
                gross: "15.00",
                confirmed_at: cursor ? 1700000500 : 1700000200,
              },
            ],
            next_cursor: cursor ? "cur_page_3" : "cur_page_2",
          }),
        );
        return;
      }
      res.statusCode = 404;
      res.end(JSON.stringify({ type: "about:blank", title: "Not Found", status: 404, detail: "Not found." }));
    });
  });

  await new Promise((r) => server.listen(0, "127.0.0.1", r));
  const port = server.address().port;
  const baseUrl = `http://127.0.0.1:${port}`;

  try {
    // Rejects loopback HTTP without allowLoopbackHttp: true
    assert.throws(
      () =>
        createPaymosClient({
          apiKey: "pk_test_demo",
          apiSecret: "sk_test_demo",
          baseUrl,
        }),
      /strictly locked/i,
    );

    const paymentClient = createPaymosClient({
      apiKey: "pk_test_demo",
      apiSecret: "sk_test_demo",
      baseUrl,
      allowLoopbackHttp: true,
      defaultProjectId: "prj_mock_1",
      nowSeconds: () => 1700000000,
    });

    // 1. Unsigned GET /v1/time
    const t = await paymentClient.getTime();
    assert.equal(t.server_time, 1700000123);
    const timeReq = seenRequests.at(-1);
    assert.equal(timeReq.headers.authorization, undefined);
    assert.equal(timeReq.headers["x-request-timestamp"], undefined);

    // 2. Payment key cannot call getBalances
    await assert.rejects(() => paymentClient.getBalances(), /Payout key/i);

    // 3. Payout key calls getBalances (top-level JSON array)
    const payoutClient = createPaymosClient({
      apiKey: "rk_test_demo",
      apiSecret: "sk_test_demo",
      baseUrl,
      allowLoopbackHttp: true,
      nowSeconds: () => 1700000000,
    });
    const balances = await payoutClient.getBalances();
    assert.equal(balances.length, 2);
    assert.equal(balances.at(0)?.currency, "USDT");
    assert.equal(balances.at(1)?.available, "0.050000");

    // 4. Create & Cancel invoice (requires reason)
    const inv = await paymentClient.createInvoice({
      amount: "10.00",
      currency: "USD",
      external_order_id: "WGT_CLIENT_1",
    });
    assert.equal(inv.invoice_id, "inv_live_mock_1");
    await assert.rejects(() => paymentClient.cancelInvoice("inv_live_mock_1", "   "), /reason/i);
    const cancelled = await paymentClient.cancelInvoice("inv_live_mock_1", "Buyer changed mind");
    assert.equal(cancelled.status, "cancelled");
    assert.deepEqual(JSON.parse(seenRequests.at(-1).body), { reason: "Buyer changed mind" });

    // 5. Refunds reject forbidden fields
    await assert.rejects(
      () =>
        paymentClient.createRefund({
          invoice_id: "inv_live_mock_1",
          mode: "full",
          external_order_id: "ref-1",
          amount: "10.00",
        }),
      /forbidden/i,
    );
    const refund = await paymentClient.createRefund({
      invoice_id: "inv_live_mock_1",
      mode: "full",
      external_order_id: "ref-1",
    });
    assert.equal(refund.withdrawal_id, "wdr_ref_1");

    // 6. Payment channel creation
    const ch = await paymentClient.createPaymentChannel({ external_id: "agent-user-1" });
    assert.equal(ch.id, "pch_1");

    // 7. Payment channel deposits bind `confirmed_from` across pages
    const page1 = await paymentClient.listPaymentChannelDeposits({
      confirmed_from: 1700000000,
      limit: 50,
    });
    assert.equal(page1.next_cursor, "cur_page_2");
    assert.equal(page1.confirmed_from, 1700000000);

    // Passing nextQuery() keeps confirmed_from identically bound
    const page2 = await paymentClient.listPaymentChannelDeposits(page1.nextQuery());
    assert.equal(page2.items.at(0)?.id, "pcd_2");
    assert.ok(seenRequests.at(-1).url.includes("confirmed_from=1700000000"));
    assert.ok(seenRequests.at(-1).url.includes("cursor=cur_page_2"));

    // Auto-binds confirmed_from if caller resumes with cursor alone
    const page3 = await paymentClient.listPaymentChannelDeposits({ cursor: page2.next_cursor });
    assert.equal(page3.confirmed_from, 1700000000);
    assert.ok(seenRequests.at(-1).url.includes("confirmed_from=1700000000"));

    // Mutating confirmed_from on an issued cursor MUST reject
    await assert.rejects(
      () =>
        paymentClient.listPaymentChannelDeposits({
          cursor: page2.next_cursor,
          confirmed_from: 1700009999,
        }),
      /different confirmed_from bound/i,
    );
  } finally {
    await new Promise((r) => server.close(r));
  }
});
