// Copyright 2022 Google LLC
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//      http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.
//
////////////////////////////////////////////////////////////////////////////////

import com.code_intelligence.jazzer.api.BugDetectors;
import com.code_intelligence.jazzer.api.FuzzedDataProvider;
import com.code_intelligence.jazzer.api.FuzzerSecurityIssueHigh;
import org.h2.tools.Server;
import java.sql.Connection;
import java.sql.DatabaseMetaData;
import java.sql.DriverManager;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.PreparedStatement;

public class TestServer {

	private static String g_shutdownPassword = "ServerShutdownPassword"; // needs to be non-empty string
	private Server m_server = null;
	private boolean m_verbose;
	private String m_password;

	String getDatabasePassword() {
		return m_password;
	}

	void diagnostic(String message) {
		if (m_verbose) {
			System.out.println(message);
		}
	}

	void diagnostic(Exception ex) {
		if (m_verbose) {
			ex.printStackTrace(System.out);
		}
	}

	TestServer(String password, boolean verbose) throws SQLException {
		m_verbose = verbose;
		m_password = password;

		String args[] = new String[]{ "-tcpPassword", g_shutdownPassword, "-ifNotExists", "-tcpDaemon" };
		m_server = Server.createTcpServer(args);
		// connecting to our own server is expected, connections to anywhere else are still reported
		BugDetectors.allowNetworkConnections((host, port) -> port == m_server.getPort());
		m_server.start();
		diagnostic("Server started");

		try {
			// passwords default to empty string/null
			setPassword("", password);
		} catch (SQLException ex) {
			setPassword(password, password);
		}
	}

	String getConnectionURL() {
		return "jdbc:h2:" + m_server.getURL() + "/~/" + getTestName() + ";";
	}

	Connection getConnection() throws SQLException {
		return getConnection("PASSWORD=" + getDatabasePassword() + ";");
	}

	Connection getConnection(String options) throws SQLException {
		Connection connection = DriverManager.getConnection(getConnectionURL() + options, null, null);
		
		DatabaseMetaData metaData = connection.getMetaData();
		diagnostic("Connected to " + metaData.getDatabaseProductName() + "-" + metaData.getDatabaseProductVersion() + " via " + metaData.getURL());

		return connection;
	}

	void setPassword(String oldPassword, String newPassword) throws SQLException {
		Connection connection = getConnection("PASSWORD=" + oldPassword);
		PreparedStatement statement = connection.prepareStatement("SET PASSWORD ?");
		statement.setString(1, newPassword);
		statement.executeUpdate();
		diagnostic("Password reset.");
	}

	boolean isRunning() {
		return m_server.isRunning(true);
	}

	void stop() throws SQLException {
		m_server.shutdownTcpServer(m_server.getURL(), g_shutdownPassword, true, true);
		m_server.stop();
		diagnostic("Server stopped");
	}

	public String getTestName() {
		return getClass().getSimpleName();
	}
}
