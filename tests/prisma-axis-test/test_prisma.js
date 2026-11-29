/**
 * AXIS Prisma single-statement production test harness.
 *
 * Invoked as a subprocess from pytest with DATABASE_URL set.
 * Prints structured JSON results to stdout for the Python harness.
 *
 * Tests (single-statement only — batch/bulk skipped per policy):
 *   parameterized_select   — SELECT through proxy
 *   single_insert          — single-row INSERT
 *   single_update          — single-row UPDATE (allowed)
 *   denied_delete          — DELETE denied with SQLSTATE 42501
 *   transaction_abort      — interactive $transaction with denied DELETE => abort
 */
const { PrismaClient } = require("@prisma/client");

async function main() {
  const prisma = new PrismaClient({
    log: [],
  });
  const results = [];

  // --- parameterized_select ---
  try {
    const rows = await prisma.$queryRaw`SELECT CAST(${"prisma-select-probe"} AS TEXT) AS val`;
    if (rows[0].val === "prisma-select-probe") {
      results.push({ test: "parameterized_select", status: "PASS" });
    } else {
      results.push({ test: "parameterized_select", status: "FAIL", detail: `unexpected: ${rows[0].val}` });
    }
  } catch (e) {
    results.push({ test: "parameterized_select", status: "FAIL", detail: e.message });
  }

  // --- single_insert ---
  try {
    const itemId = 700000 + Math.floor(Math.random() * 99999);
    await prisma.axis_driver_items.create({
      data: { id: itemId, tenant_id: "tenant_real_driver", name: "prisma-insert-test", counter: 1 },
    });
    results.push({ test: "single_insert", status: "PASS", item_id: itemId });
  } catch (e) {
    results.push({ test: "single_insert", status: "FAIL", detail: e.message });
  }

  // --- single_update ---
  try {
    const updated = await prisma.orders.update({
      where: { id: 2 },
      data: { status: "prisma_updated" },
    });
    if (updated.id === 2 && updated.status === "prisma_updated") {
      results.push({ test: "single_update", status: "PASS" });
    } else {
      results.push({ test: "single_update", status: "FAIL", detail: "wrong row returned" });
    }
  } catch (e) {
    results.push({ test: "single_update", status: "FAIL", detail: e.message });
  }
  try {
    await prisma.$executeRaw`UPDATE orders SET status = 'pending' WHERE id = 2`;
  } catch (e) {
    // Best-effort reset
  }

  // --- denied_delete ---
  try {
    await prisma.axis_driver_items.delete({ where: { id: 100 } });
    results.push({ test: "denied_delete", status: "FAIL", detail: "delete was not denied" });
  } catch (e) {
    // Prisma wraps the error; check for 42501 in the message
    const msg = e.message || "";
    if (msg.includes("42501") || msg.includes("insufficient_privilege") || msg.includes("InsufficientPrivilege")) {
      results.push({ test: "denied_delete", status: "PASS", sqlstate: "42501" });
    } else {
      results.push({ test: "denied_delete", status: "FAIL", detail: msg.slice(0, 500) });
    }
  }

  // Verify connection usable after deny
  try {
    const check = await prisma.$queryRaw`SELECT 1 AS val`;
    if (check[0].val !== 1) {
      results.push({ test: "post_deny_connection", status: "FAIL", detail: "unexpected value" });
    }
  } catch (e) {
    results.push({ test: "post_deny_connection", status: "FAIL", detail: e.message });
  }

  // --- transaction_abort ---
  try {
    await prisma.$transaction(async (tx) => {
      // Allowed UPDATE
      await tx.orders.update({
        where: { id: 1 },
        data: { status: "shipped" },
      });
      // Denied DELETE — should throw
      await tx.orders.deleteMany({
        where: { amount: { gt: 50000 } },
      });
    });
    results.push({ test: "transaction_abort", status: "FAIL", detail: "transaction did not abort" });
  } catch (e) {
    const msg = e.message || "";
    if (msg.includes("42501") || msg.includes("insufficient_privilege") || msg.includes("InsufficientPrivilege") || msg.includes("rolled back")) {
      // After abort, verify orders were not modified (order 1 should still be 'pending')
      try {
        const order = await prisma.orders.findUnique({ where: { id: 1 } });
        if (order.status === "pending") {
          results.push({ test: "transaction_abort", status: "PASS" });
        } else {
          results.push({ test: "transaction_abort", status: "FAIL", detail: `order 1 status=${order.status} expected=pending` });
        }
      } catch (verifyErr) {
        results.push({ test: "transaction_abort", status: "FAIL", detail: `verify failed: ${verifyErr.message}` });
      }
    } else {
      results.push({ test: "transaction_abort", status: "FAIL", detail: msg.slice(0, 500) });
    }
  }

  // Reset orders via raw SQL
  try {
    await prisma.$executeRaw`UPDATE orders SET status = 'pending' WHERE id IN (1, 2, 3)`;
  } catch (e) {
    // Best-effort reset
  }

  // --- savepoint_recovery ---
  try {
    await prisma.$transaction(async (tx) => {
      await tx.orders.update({
        where: { id: 1 },
        data: { status: "pre_savepoint" },
      });
      await tx.$executeRawUnsafe("SAVEPOINT axis_sp");
      try {
        await tx.orders.deleteMany({
          where: { status: "pre_savepoint" },
        });
        throw new Error("delete was not denied");
      } catch (e) {
        const msg = e.message || "";
        if (
          !msg.includes("42501") &&
          !msg.includes("insufficient_privilege") &&
          !msg.includes("InsufficientPrivilege")
        ) {
          throw e;
        }
      }
      await tx.$executeRawUnsafe("ROLLBACK TO SAVEPOINT axis_sp");
      await tx.orders.update({
        where: { id: 3 },
        data: { status: "after_recovery" },
      });
    });

    const orders = await prisma.orders.findMany({
      where: { id: { in: [1, 2, 3] } },
      orderBy: { id: "asc" },
    });
    const statuses = Object.fromEntries(orders.map((order) => [order.id, order.status]));
    if (
      statuses[1] === "pre_savepoint" &&
      statuses[2] === "pending" &&
      statuses[3] === "after_recovery"
    ) {
      results.push({ test: "savepoint_recovery", status: "PASS" });
    } else {
      results.push({
        test: "savepoint_recovery",
        status: "FAIL",
        detail: `unexpected statuses: ${JSON.stringify(statuses)}`,
      });
    }
  } catch (e) {
    results.push({ test: "savepoint_recovery", status: "FAIL", detail: (e.message || "").slice(0, 500) });
  }

  // Reset orders via raw SQL
  try {
    await prisma.$executeRaw`UPDATE orders SET status = 'pending' WHERE id IN (1, 2, 3)`;
  } catch (e) {
    // Best-effort reset
  }

  await prisma.$disconnect();

  console.log(JSON.stringify(results, null, 2));
}

main().catch((e) => {
  console.error(e);
  process.exit(1);
});
