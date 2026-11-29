package com.axis.test;

import java.sql.*;
import java.util.ArrayList;
import java.util.List;

public class JdbcAxisTest {
    public static void main(String[] args) throws Exception {
        if (args.length < 1) {
            System.err.println("Usage: JdbcAxisTest <jdbc-url>");
            System.exit(1);
        }
        String url = args[0];
        String backendUrl = url;
        String mode = "";
        if (args.length >= 2) {
            if ("default_connection".equals(args[1])) {
                mode = args[1];
            } else {
                backendUrl = args[1];
            }
        }
        if (args.length >= 3) {
            mode = args[2];
        }

        if ("default_connection".equals(mode)) {
            runDefaultConnectionProbe(url);
            return;
        }

        java.util.Properties props = new java.util.Properties();
        props.setProperty("assumeMinServerVersion", "12");

        List<String> results = new ArrayList<>();
        runParameterizedSelect(url, props, results);
        runParameterizedInsert(url, props, results);
        runParameterizedUpdate(url, props, results);
        runDeniedDelete(url, props, results);
        runTransactionAbort(url, props, results);
        resetOrders(url, props);
        runSavepointRecovery(url, props, results);
        resetOrders(url, props);
        runBatchInsertAllSuccess(url, props, results);
        runBatchDeniedDelete(url, props, results);
        runBatchExceedsSizeBound(url, props, results);
        runPreparedBatchAutocommitSizeBoundPersistence(url, backendUrl, props, results);
        runPreparedBatchExplicitTransactionSizeBoundRollback(url, backendUrl, props, results);
        runEmptyBatch(url, props, results);
        runStatementBatchAutocommitDeniedSecondItem(url, backendUrl, props, results);
        runStatementBatchExplicitTransactionDeniedSecondItem(url, backendUrl, props, results);

        printResults(results);
    }

    private static void runParameterizedSelect(String url, java.util.Properties props, List<String> results) {
        try (Connection conn = DriverManager.getConnection(url, props);
             PreparedStatement ps = conn.prepareStatement("SELECT CAST(? AS TEXT)")) {
            ps.setString(1, "jdbc-select-probe");
            ResultSet rs = ps.executeQuery();
            rs.next();
            String val = rs.getString(1);
            if ("jdbc-select-probe".equals(val)) {
                results.add("{\"test\":\"parameterized_select\",\"status\":\"PASS\"}");
            } else {
                results.add("{\"test\":\"parameterized_select\",\"status\":\"FAIL\",\"detail\":\"unexpected value: " + escapeJson(val) + "\"}");
            }
        } catch (Exception e) {
            results.add("{\"test\":\"parameterized_select\",\"status\":\"FAIL\",\"detail\":\"" + escapeJson(e.getMessage()) + "\"}");
        }
    }

    private static void runParameterizedInsert(String url, java.util.Properties props, List<String> results) {
        try (Connection conn = DriverManager.getConnection(url, props)) {
            conn.setAutoCommit(false);
            int itemId = 900000 + (int) (Math.random() * 99999);
            try (PreparedStatement ps = conn.prepareStatement(
                    "INSERT INTO axis_driver_items (id, tenant_id, name, counter) VALUES (?, 'tenant_real_driver', ?, ?)")) {
                ps.setInt(1, itemId);
                ps.setString(2, "jdbc-insert-test");
                ps.setInt(3, 1);
                int rows = ps.executeUpdate();
                conn.commit();
                if (rows == 1) {
                    results.add("{\"test\":\"parameterized_insert\",\"status\":\"PASS\",\"item_id\":" + itemId + "}");
                } else {
                    results.add("{\"test\":\"parameterized_insert\",\"status\":\"FAIL\",\"detail\":\"rows=" + rows + "\"}");
                }
            } catch (Exception e) {
                conn.rollback();
                results.add("{\"test\":\"parameterized_insert\",\"status\":\"FAIL\",\"detail\":\"" + escapeJson(e.getMessage()) + "\"}");
            }
        } catch (Exception e) {
            results.add("{\"test\":\"parameterized_insert\",\"status\":\"FAIL\",\"detail\":\"" + escapeJson(e.getMessage()) + "\"}");
        }
    }

    private static void runParameterizedUpdate(String url, java.util.Properties props, List<String> results) {
        try (Connection conn = DriverManager.getConnection(url, props)) {
            conn.setAutoCommit(false);
            try (PreparedStatement ps = conn.prepareStatement(
                    "UPDATE axis_driver_items SET counter = counter + 1 WHERE id = 100 AND tenant_id = 'tenant_real_driver'")) {
                int rows = ps.executeUpdate();
                conn.commit();
                if (rows == 1) {
                    results.add("{\"test\":\"parameterized_update\",\"status\":\"PASS\"}");
                } else {
                    results.add("{\"test\":\"parameterized_update\",\"status\":\"FAIL\",\"detail\":\"rows=" + rows + "\"}");
                }
            } catch (Exception e) {
                conn.rollback();
                results.add("{\"test\":\"parameterized_update\",\"status\":\"FAIL\",\"detail\":\"" + escapeJson(e.getMessage()) + "\"}");
            }
        } catch (Exception e) {
            results.add("{\"test\":\"parameterized_update\",\"status\":\"FAIL\",\"detail\":\"" + escapeJson(e.getMessage()) + "\"}");
        }
    }

    private static void runDeniedDelete(String url, java.util.Properties props, List<String> results) {
        try (Connection conn = DriverManager.getConnection(url, props);
             PreparedStatement ps = conn.prepareStatement("DELETE FROM axis_driver_items WHERE name = ?")) {
            ps.setString(1, "jdbc-delete-probe");
            ps.executeUpdate();
            results.add("{\"test\":\"denied_delete\",\"status\":\"FAIL\",\"detail\":\"delete was not denied\"}");
        } catch (SQLException e) {
            if ("42501".equals(e.getSQLState())) {
                results.add("{\"test\":\"denied_delete\",\"status\":\"PASS\",\"sqlstate\":\"42501\"}");
            } else {
                results.add("{\"test\":\"denied_delete\",\"status\":\"FAIL\",\"detail\":\"wrong sqlstate: " + e.getSQLState() + " - " + escapeJson(e.getMessage()) + "\"}");
            }
        } catch (Exception e) {
            results.add("{\"test\":\"denied_delete\",\"status\":\"FAIL\",\"detail\":\"" + escapeJson(e.getMessage()) + "\"}");
        }
    }

    private static void runTransactionAbort(String url, java.util.Properties props, List<String> results) {
        try (Connection conn = DriverManager.getConnection(url, props);
             Statement st = conn.createStatement()) {
            conn.setAutoCommit(true);
            st.execute("BEGIN");
            st.executeUpdate("UPDATE orders SET status = 'shipped' WHERE id = 1");
            try {
                st.executeUpdate("DELETE FROM orders WHERE amount > 50000");
                results.add("{\"test\":\"transaction_abort\",\"status\":\"FAIL\",\"detail\":\"delete was not denied\"}");
                st.execute("ROLLBACK");
            } catch (SQLException e) {
                if (!"42501".equals(e.getSQLState())) {
                    results.add("{\"test\":\"transaction_abort\",\"status\":\"FAIL\",\"detail\":\"wrong sqlstate on deny: " + e.getSQLState() + "\"}");
                    st.execute("ROLLBACK");
                    return;
                }
                try {
                    st.executeUpdate("UPDATE orders SET status = 'shipped' WHERE id = 2");
                    results.add("{\"test\":\"transaction_abort\",\"status\":\"FAIL\",\"detail\":\"post-deny DML did not fail\"}");
                } catch (SQLException aborted) {
                    if ("25P02".equals(aborted.getSQLState())) {
                        st.execute("ROLLBACK");
                        ResultSet rs = st.executeQuery("SELECT 1");
                        rs.next();
                        results.add(rs.getInt(1) == 1
                                ? "{\"test\":\"transaction_abort\",\"status\":\"PASS\"}"
                                : "{\"test\":\"transaction_abort\",\"status\":\"FAIL\",\"detail\":\"post-rollback recovery failed\"}");
                    } else {
                        results.add("{\"test\":\"transaction_abort\",\"status\":\"FAIL\",\"detail\":\"wrong aborted sqlstate: " + aborted.getSQLState() + "\"}");
                        st.execute("ROLLBACK");
                    }
                }
            }
        } catch (Exception e) {
            results.add("{\"test\":\"transaction_abort\",\"status\":\"FAIL\",\"detail\":\"" + escapeJson(e.getMessage()) + "\"}");
        }
    }

    private static void runSavepointRecovery(String url, java.util.Properties props, List<String> results) {
        try (Connection conn = DriverManager.getConnection(url, props);
             Statement st = conn.createStatement()) {
            conn.setAutoCommit(true);
            st.execute("BEGIN");
            st.executeUpdate("UPDATE orders SET status = 'pre_savepoint' WHERE id = 1");
            st.execute("SAVEPOINT axis_sp");
            try {
                st.executeUpdate("DELETE FROM orders WHERE status = 'pre_savepoint'");
                results.add("{\"test\":\"savepoint_recovery\",\"status\":\"FAIL\",\"detail\":\"delete was not denied\"}");
                st.execute("ROLLBACK");
            } catch (SQLException e) {
                if (!"42501".equals(e.getSQLState())) {
                    results.add("{\"test\":\"savepoint_recovery\",\"status\":\"FAIL\",\"detail\":\"wrong deny sqlstate: " + e.getSQLState() + "\"}");
                    st.execute("ROLLBACK");
                    return;
                }
                try {
                    st.executeUpdate("UPDATE orders SET status = 'should_not_persist' WHERE id = 2");
                } catch (SQLException ignored) {
                    // Expected in failed transaction state.
                }
                st.execute("ROLLBACK TO SAVEPOINT axis_sp");
                st.executeUpdate("UPDATE orders SET status = 'after_recovery' WHERE id = 3");
                st.execute("COMMIT");
                ResultSet rs = st.executeQuery("SELECT 1");
                rs.next();
                results.add(rs.getInt(1) == 1
                        ? "{\"test\":\"savepoint_recovery\",\"status\":\"PASS\"}"
                        : "{\"test\":\"savepoint_recovery\",\"status\":\"FAIL\",\"detail\":\"post-commit recovery failed\"}");
            }
        } catch (Exception e) {
            results.add("{\"test\":\"savepoint_recovery\",\"status\":\"FAIL\",\"detail\":\"" + escapeJson(e.getMessage()) + "\"}");
        }
    }

    private static void runBatchInsertAllSuccess(String url, java.util.Properties props, List<String> results) {
        try (Connection conn = DriverManager.getConnection(url, props)) {
            conn.setAutoCommit(false);
            int baseId = 800000 + (int) (Math.random() * 99999);
            try (PreparedStatement ps = conn.prepareStatement(
                    "INSERT INTO axis_driver_items (id, tenant_id, name, counter) VALUES (?, 'tenant_real_driver', ?, ?)")) {
                for (int i = 0; i < 3; i++) {
                    ps.setInt(1, baseId + i);
                    ps.setString(2, "batch-row-" + i);
                    ps.setInt(3, i + 1);
                    ps.addBatch();
                }
                int[] counts = ps.executeBatch();
                conn.commit();
                results.add(counts.length == 3
                        ? "{\"test\":\"batch_insert_all_success\",\"status\":\"PASS\",\"count\":3}"
                        : "{\"test\":\"batch_insert_all_success\",\"status\":\"FAIL\",\"detail\":\"count=" + counts.length + "\"}");
            } catch (Exception e) {
                conn.rollback();
                results.add("{\"test\":\"batch_insert_all_success\",\"status\":\"FAIL\",\"detail\":\"" + escapeJson(e.getMessage()) + "\"}");
            }
        } catch (Exception e) {
            results.add("{\"test\":\"batch_insert_all_success\",\"status\":\"FAIL\",\"detail\":\"" + escapeJson(e.getMessage()) + "\"}");
        }
    }

    private static void runBatchDeniedDelete(String url, java.util.Properties props, List<String> results) {
        try (Connection conn = DriverManager.getConnection(url, props)) {
            conn.setAutoCommit(false);
            try (PreparedStatement ps = conn.prepareStatement("DELETE FROM axis_driver_items WHERE name = ?")) {
                ps.setString(1, "jdbc-batch-delete-1");
                ps.addBatch();
                ps.setString(1, "jdbc-batch-delete-2");
                ps.addBatch();
                try {
                    ps.executeBatch();
                    conn.commit();
                    results.add("{\"test\":\"batch_denied_delete\",\"status\":\"FAIL\",\"detail\":\"delete batch was not denied\"}");
                } catch (SQLException e) {
                    boolean has42501 = hasSqlState(e, "42501");
                    conn.rollback();
                    boolean usable = connectionUsable(conn);
                    results.add(has42501 && usable
                            ? "{\"test\":\"batch_denied_delete\",\"status\":\"PASS\",\"sqlstate\":\"42501\",\"connection_usable\":true}"
                            : "{\"test\":\"batch_denied_delete\",\"status\":\"FAIL\",\"detail\":\"has42501=" + has42501 + " usable=" + usable + " sqlstate=" + e.getSQLState() + " msg=" + escapeJson(e.getMessage()) + "\"}");
                }
            }
        } catch (Exception e) {
            results.add("{\"test\":\"batch_denied_delete\",\"status\":\"FAIL\",\"detail\":\"" + escapeJson(e.getMessage()) + "\"}");
        }
    }

    private static void runBatchExceedsSizeBound(String url, java.util.Properties props, List<String> results) {
        try (Connection conn = DriverManager.getConnection(url, props)) {
            conn.setAutoCommit(false);
            int baseId = 700000 + (int) (Math.random() * 99999);
            try (PreparedStatement ps = conn.prepareStatement(
                    "INSERT INTO axis_driver_items (id, tenant_id, name, counter) VALUES (?, 'tenant_real_driver', ?, ?)")) {
                for (int i = 0; i < 257; i++) {
                    ps.setInt(1, baseId + i);
                    ps.setString(2, "oversized-batch-" + i);
                    ps.setInt(3, i);
                    ps.addBatch();
                }
                try {
                    ps.executeBatch();
                    conn.commit();
                    results.add("{\"test\":\"batch_exceeds_size_bound\",\"status\":\"FAIL\",\"detail\":\"oversized batch was not rejected\"}");
                } catch (SQLException e) {
                    boolean has42501 = hasSqlState(e, "42501");
                    boolean hasReason = exceptionChainText(e).contains("extended_batch_too_large");
                    conn.rollback();
                    boolean usable = connectionUsable(conn);
                    results.add(has42501 && hasReason && usable
                            ? "{\"test\":\"batch_exceeds_size_bound\",\"status\":\"PASS\",\"sqlstate\":\"42501\",\"connection_usable\":true}"
                            : "{\"test\":\"batch_exceeds_size_bound\",\"status\":\"FAIL\",\"detail\":\"has42501=" + has42501 + " hasReason=" + hasReason + " usable=" + usable + " msg=" + escapeJson(e.getMessage()) + "\"}");
                }
            }
        } catch (Exception e) {
            results.add("{\"test\":\"batch_exceeds_size_bound\",\"status\":\"FAIL\",\"detail\":\"" + escapeJson(e.getMessage()) + "\"}");
        }
    }

    private static void runPreparedBatchAutocommitSizeBoundPersistence(String url, String backendUrl, java.util.Properties props, List<String> results) {
        int baseId = 300000 + (int) (Math.random() * 99999);
        int batchSize = 257;
        cleanupBatchProbeRange(backendUrl, props, baseId, baseId + batchSize);
        try (Connection conn = DriverManager.getConnection(url, props)) {
            conn.setAutoCommit(true);
            try (PreparedStatement ps = conn.prepareStatement(
                    "INSERT INTO axis_driver_items (id, tenant_id, name, counter) VALUES (?, 'tenant_real_driver', ?, ?)")) {
                for (int i = 0; i < batchSize; i++) {
                    ps.setInt(1, baseId + i);
                    ps.setString(2, "autocommit-bound-" + i);
                    ps.setInt(3, i);
                    ps.addBatch();
                }
                try {
                    ps.executeBatch();
                    results.add("{\"test\":\"prepared_batch_autocommit_size_bound_persistence\",\"status\":\"FAIL\",\"detail\":\"oversized batch was not rejected\"}");
                } catch (SQLException e) {
                    boolean has42501 = hasSqlState(e, "42501");
                    boolean hasReason = exceptionChainText(e).contains("extended_batch_too_large");
                    boolean firstPresent = rowExists(backendUrl, props, baseId);
                    int persistedCount = countRowsInRange(backendUrl, props, baseId, baseId + batchSize);
                    boolean usable = connectionUsable(conn);
                    results.add(has42501 && hasReason && usable
                            ? "{\"test\":\"prepared_batch_autocommit_size_bound_persistence\",\"status\":\"PASS\",\"sqlstate\":\"42501\",\"first_item_present\":" + firstPresent + ",\"persisted_count\":" + persistedCount + ",\"connection_usable\":true}"
                            : "{\"test\":\"prepared_batch_autocommit_size_bound_persistence\",\"status\":\"FAIL\",\"detail\":\"has42501=" + has42501 + " hasReason=" + hasReason + " firstPresent=" + firstPresent + " persistedCount=" + persistedCount + " usable=" + usable + " msg=" + escapeJson(e.getMessage()) + "\"}");
                }
            }
        } catch (Exception e) {
            results.add("{\"test\":\"prepared_batch_autocommit_size_bound_persistence\",\"status\":\"FAIL\",\"detail\":\"" + escapeJson(e.getMessage()) + "\"}");
        } finally {
            cleanupBatchProbeRange(backendUrl, props, baseId, baseId + batchSize);
        }
    }

    private static void runPreparedBatchExplicitTransactionSizeBoundRollback(String url, String backendUrl, java.util.Properties props, List<String> results) {
        int baseId = 400000 + (int) (Math.random() * 99999);
        int batchSize = 257;
        cleanupBatchProbeRange(backendUrl, props, baseId, baseId + batchSize);
        try (Connection conn = DriverManager.getConnection(url, props)) {
            conn.setAutoCommit(false);
            try (PreparedStatement ps = conn.prepareStatement(
                    "INSERT INTO axis_driver_items (id, tenant_id, name, counter) VALUES (?, 'tenant_real_driver', ?, ?)")) {
                for (int i = 0; i < batchSize; i++) {
                    ps.setInt(1, baseId + i);
                    ps.setString(2, "tx-bound-" + i);
                    ps.setInt(3, i);
                    ps.addBatch();
                }
                try {
                    ps.executeBatch();
                    conn.commit();
                    results.add("{\"test\":\"prepared_batch_explicit_transaction_size_bound_rollback\",\"status\":\"FAIL\",\"detail\":\"oversized batch was not rejected\"}");
                } catch (SQLException e) {
                    boolean has42501 = hasSqlState(e, "42501");
                    boolean hasReason = exceptionChainText(e).contains("extended_batch_too_large");
                    conn.rollback();
                    int persistedCount = countRowsInRange(backendUrl, props, baseId, baseId + batchSize);
                    boolean usable = connectionUsable(conn);
                    results.add(has42501 && hasReason && persistedCount == 0 && usable
                            ? "{\"test\":\"prepared_batch_explicit_transaction_size_bound_rollback\",\"status\":\"PASS\",\"sqlstate\":\"42501\",\"persisted_count\":0,\"connection_usable\":true}"
                            : "{\"test\":\"prepared_batch_explicit_transaction_size_bound_rollback\",\"status\":\"FAIL\",\"detail\":\"has42501=" + has42501 + " hasReason=" + hasReason + " persistedCount=" + persistedCount + " usable=" + usable + " msg=" + escapeJson(e.getMessage()) + "\"}");
                }
            }
        } catch (Exception e) {
            results.add("{\"test\":\"prepared_batch_explicit_transaction_size_bound_rollback\",\"status\":\"FAIL\",\"detail\":\"" + escapeJson(e.getMessage()) + "\"}");
        } finally {
            cleanupBatchProbeRange(backendUrl, props, baseId, baseId + batchSize);
        }
    }

    private static void runEmptyBatch(String url, java.util.Properties props, List<String> results) {
        try (Connection conn = DriverManager.getConnection(url, props);
             PreparedStatement ps = conn.prepareStatement(
                     "INSERT INTO axis_driver_items (id, tenant_id, name, counter) VALUES (?, 'tenant_real_driver', ?, ?)")) {
            int[] counts = ps.executeBatch();
            results.add(counts.length == 0
                    ? "{\"test\":\"batch_empty\",\"status\":\"PASS\"}"
                    : "{\"test\":\"batch_empty\",\"status\":\"FAIL\",\"detail\":\"count=" + counts.length + "\"}");
        } catch (Exception e) {
            results.add("{\"test\":\"batch_empty\",\"status\":\"FAIL\",\"detail\":\"" + escapeJson(e.getMessage()) + "\"}");
        }
    }

    private static void runStatementBatchAutocommitDeniedSecondItem(String url, String backendUrl, java.util.Properties props, List<String> results) {
        int firstId = 600000 + (int) (Math.random() * 99999);
        int thirdId = firstId + 1;
        cleanupBatchProbeRows(backendUrl, props, firstId, thirdId);
        try (Connection conn = DriverManager.getConnection(url, props);
             Statement st = conn.createStatement()) {
            conn.setAutoCommit(true);
            st.addBatch("INSERT INTO axis_driver_items (id, tenant_id, name, counter) VALUES (" + firstId + ", 'tenant_real_driver', 'jdbc-autocommit-before-deny', 1)");
            st.addBatch("DELETE FROM axis_driver_items WHERE id = 100");
            st.addBatch("INSERT INTO axis_driver_items (id, tenant_id, name, counter) VALUES (" + thirdId + ", 'tenant_real_driver', 'jdbc-autocommit-after-deny', 1)");
            try {
                st.executeBatch();
                results.add("{\"test\":\"batch_autocommit_denied_second_item_persistence\",\"status\":\"FAIL\",\"detail\":\"batch was not denied\"}");
            } catch (SQLException e) {
                boolean has42501 = hasSqlState(e, "42501");
                boolean firstPresent = rowExists(backendUrl, props, firstId);
                boolean thirdPresent = rowExists(backendUrl, props, thirdId);
                boolean usable = connectionUsable(conn);
                results.add(has42501 && !thirdPresent && usable
                        ? "{\"test\":\"batch_autocommit_denied_second_item_persistence\",\"status\":\"PASS\",\"sqlstate\":\"42501\",\"first_item_present\":" + firstPresent + ",\"third_item_present\":false,\"connection_usable\":true}"
                        : "{\"test\":\"batch_autocommit_denied_second_item_persistence\",\"status\":\"FAIL\",\"detail\":\"has42501=" + has42501 + " firstPresent=" + firstPresent + " thirdPresent=" + thirdPresent + " usable=" + usable + " msg=" + escapeJson(e.getMessage()) + "\"}");
            }
        } catch (Exception e) {
            results.add("{\"test\":\"batch_autocommit_denied_second_item_persistence\",\"status\":\"FAIL\",\"detail\":\"" + escapeJson(e.getMessage()) + "\"}");
        } finally {
            cleanupBatchProbeRows(backendUrl, props, firstId, thirdId);
        }
    }

    private static void runStatementBatchExplicitTransactionDeniedSecondItem(String url, String backendUrl, java.util.Properties props, List<String> results) {
        int firstId = 500000 + (int) (Math.random() * 99999);
        int thirdId = firstId + 1;
        cleanupBatchProbeRows(backendUrl, props, firstId, thirdId);
        try (Connection conn = DriverManager.getConnection(url, props);
             Statement st = conn.createStatement()) {
            conn.setAutoCommit(false);
            st.addBatch("INSERT INTO axis_driver_items (id, tenant_id, name, counter) VALUES (" + firstId + ", 'tenant_real_driver', 'jdbc-tx-before-deny', 1)");
            st.addBatch("DELETE FROM axis_driver_items WHERE id = 100");
            st.addBatch("INSERT INTO axis_driver_items (id, tenant_id, name, counter) VALUES (" + thirdId + ", 'tenant_real_driver', 'jdbc-tx-after-deny', 1)");
            try {
                st.executeBatch();
                conn.commit();
                results.add("{\"test\":\"batch_explicit_transaction_denied_second_item_rollback\",\"status\":\"FAIL\",\"detail\":\"batch was not denied\"}");
            } catch (SQLException e) {
                boolean has42501 = hasSqlState(e, "42501");
                conn.rollback();
                boolean firstPresent = rowExists(backendUrl, props, firstId);
                boolean thirdPresent = rowExists(backendUrl, props, thirdId);
                boolean usable = connectionUsable(conn);
                results.add(has42501 && !firstPresent && !thirdPresent && usable
                        ? "{\"test\":\"batch_explicit_transaction_denied_second_item_rollback\",\"status\":\"PASS\",\"sqlstate\":\"42501\",\"first_item_present\":false,\"third_item_present\":false,\"connection_usable\":true}"
                        : "{\"test\":\"batch_explicit_transaction_denied_second_item_rollback\",\"status\":\"FAIL\",\"detail\":\"has42501=" + has42501 + " firstPresent=" + firstPresent + " thirdPresent=" + thirdPresent + " usable=" + usable + " msg=" + escapeJson(e.getMessage()) + "\"}");
            }
        } catch (Exception e) {
            results.add("{\"test\":\"batch_explicit_transaction_denied_second_item_rollback\",\"status\":\"FAIL\",\"detail\":\"" + escapeJson(e.getMessage()) + "\"}");
        } finally {
            cleanupBatchProbeRows(backendUrl, props, firstId, thirdId);
        }
    }

    private static void runDefaultConnectionProbe(String url) {
        List<String> results = new ArrayList<>();
        try (Connection conn = DriverManager.getConnection(url);
             PreparedStatement ps = conn.prepareStatement("SELECT CAST(? AS TEXT)")) {
            ps.setString(1, "jdbc-default-connect-probe");
            ResultSet rs = ps.executeQuery();
            rs.next();
            String val = rs.getString(1);
            if ("jdbc-default-connect-probe".equals(val)) {
                results.add("{\"test\":\"jdbc_default_connection_without_assume_min_server_version_succeeds\",\"status\":\"PASS\"}");
            } else {
                results.add("{\"test\":\"jdbc_default_connection_without_assume_min_server_version_succeeds\",\"status\":\"FAIL\",\"detail\":\"unexpected value: " + escapeJson(val) + "\"}");
            }
        } catch (Exception e) {
            results.add("{\"test\":\"jdbc_default_connection_without_assume_min_server_version_succeeds\",\"status\":\"FAIL\",\"detail\":\"" + escapeJson(e.getMessage()) + "\"}");
        }
        printResults(results);
    }

    private static void resetOrders(String url, java.util.Properties props) {
        try (Connection conn = DriverManager.getConnection(url, props);
             Statement st = conn.createStatement()) {
            st.executeUpdate("UPDATE orders SET status = 'pending' WHERE id IN (1, 2, 3)");
        } catch (Exception ignored) {
        }
    }

    private static boolean rowExists(String url, java.util.Properties props, int itemId) {
        try (Connection conn = DriverManager.getConnection(url, props);
             PreparedStatement ps = conn.prepareStatement("SELECT 1 FROM axis_driver_items WHERE id = ?")) {
            ps.setInt(1, itemId);
            ResultSet rs = ps.executeQuery();
            return rs.next();
        } catch (Exception e) {
            return false;
        }
    }

    private static void cleanupBatchProbeRows(String url, java.util.Properties props, int firstId, int thirdId) {
        try (Connection conn = DriverManager.getConnection(url, props);
             PreparedStatement ps = conn.prepareStatement("DELETE FROM axis_driver_items WHERE id IN (?, ?)")) {
            ps.setInt(1, firstId);
            ps.setInt(2, thirdId);
            ps.executeUpdate();
        } catch (Exception ignored) {
        }
    }

    private static int countRowsInRange(String url, java.util.Properties props, int startId, int endExclusive) {
        try (Connection conn = DriverManager.getConnection(url, props);
             PreparedStatement ps = conn.prepareStatement("SELECT count(*) FROM axis_driver_items WHERE id >= ? AND id < ?")) {
            ps.setInt(1, startId);
            ps.setInt(2, endExclusive);
            ResultSet rs = ps.executeQuery();
            rs.next();
            return rs.getInt(1);
        } catch (Exception e) {
            return -1;
        }
    }

    private static void cleanupBatchProbeRange(String url, java.util.Properties props, int startId, int endExclusive) {
        try (Connection conn = DriverManager.getConnection(url, props);
             PreparedStatement ps = conn.prepareStatement("DELETE FROM axis_driver_items WHERE id >= ? AND id < ?")) {
            ps.setInt(1, startId);
            ps.setInt(2, endExclusive);
            ps.executeUpdate();
        } catch (Exception ignored) {
        }
    }

    private static void printResults(List<String> results) {
        System.out.println("[");
        for (int i = 0; i < results.size(); i++) {
            System.out.print("  " + results.get(i));
            if (i < results.size() - 1) System.out.print(",");
            System.out.println();
        }
        System.out.println("]");
    }

    private static boolean hasSqlState(SQLException e, String sqlState) {
        SQLException current = e;
        while (current != null) {
            if (sqlState.equals(current.getSQLState())) {
                return true;
            }
            current = current.getNextException();
        }
        return false;
    }

    private static String exceptionChainText(SQLException e) {
        StringBuilder sb = new StringBuilder();
        SQLException current = e;
        while (current != null) {
            if (current.getMessage() != null) {
                sb.append(current.getMessage()).append('\n');
            }
            current = current.getNextException();
        }
        return sb.toString();
    }

    private static boolean connectionUsable(Connection conn) {
        try (PreparedStatement probe = conn.prepareStatement("SELECT CAST(? AS INTEGER)")) {
            probe.setInt(1, 1);
            ResultSet rs = probe.executeQuery();
            rs.next();
            return rs.getInt(1) == 1;
        } catch (Exception probeEx) {
            return false;
        }
    }

    private static String escapeJson(String s) {
        if (s == null) return "null";
        return s.replace("\\", "\\\\")
                .replace("\"", "\\\"")
                .replace("\n", "\\n")
                .replace("\r", "\\r")
                .replace("\t", "\\t");
    }
}
