/*************************************************************************
 *                                                                       *
 *  Keyfactor Community                                                  *
 *                                                                       *
 *  This software is free software; you can redistribute it and/or       *
 *  modify it under the terms of the GNU Lesser General Public           *
 *  License as published by the Free Software Foundation; either         *
 *  version 2.1 of the License, or any later version.                    *
 *                                                                       *
 *  See terms of license at gnu.org.                                     *
 *                                                                       *
 *************************************************************************/
package com.keyfactor.ejbca.client.endentity;

import java.util.List;
import java.util.Locale;

import org.apache.commons.lang3.StringUtils;
import org.ejbca.ui.cli.infrastructure.command.CommandResult;
import org.ejbca.ui.cli.infrastructure.parameter.ParameterContainer;

import com.keyfactor.ejbca.client.ErceRestCommandBase;
import com.keyfactor.ejbca.client.RestResponse;

/**
 * Base class for the commands under <code>endentity</code>, which call the v1 and v2 end entity REST resources. These
 * resources are only built in EJBCA Enterprise. Holds the options the commands share.
 */
public abstract class EndEntityCommandBase extends ErceRestCommandBase {

	/** Path of the v1 end entity resource, relative to the REST API root. */
	protected static final String V1_PATH = "/v1/endentity";
	/** Path of the v2 end entity resource, relative to the REST API root. */
	protected static final String V2_PATH = "/v2/endentity";

	protected static final String USERNAME_ARG = "--username";
	protected static final String PASSWORD_ARG = "--password";
	protected static final String PASSWORD_PROMPT_ARG = "-p";
	protected static final String TOKEN_ARG = "--token";
	protected static final String STATUS_ARG = "--status";

	/** The token types EJBCA accepts, from its <code>TokenType</code> enum. */
	protected static final List<String> TOKEN_TYPES = List.of("USERGENERATED", "P12", "BCFKS", "JKS", "PEM");
	/** The end entity statuses EJBCA accepts, from its <code>EndEntityStatus</code> enum. */
	protected static final List<String> STATUSES = List.of("NEW", "FAILED", "INITIALIZED", "INPROCESS", "GENERATED",
			"REVOKED", "HISTORICAL", "KEYRECOVERY", "WAITINGFORADDAPPROVAL");

	/** EJBCA answers 304 Not Modified, with no body, when an edit of an end entity did not go through. */
	private static final int NOT_MODIFIED = 304;

	private static final String MAIN_COMMAND = "endentity";

	@Override
	public String getMainCommand() {
		return MAIN_COMMAND;
	}

	@Override
	public String[] getCommandPath() {
		return new String[] { MAIN_COMMAND };
	}

	/** Registers the mandatory {@value #USERNAME_ARG} option. Read it with {@link #readUsername(ParameterContainer)}. */
	protected void registerUsernameParameter() {
		registerMandatoryArgument(USERNAME_ARG, "Username", "Username of the end entity.");
	}

	/**
	 * @return the username, or null if it is blank (the error has been logged)
	 */
	protected String readUsername(final ParameterContainer parameters) {
		final String username = parameters.get(USERNAME_ARG);
		if (StringUtils.isBlank(username)) {
			getLogger().error(USERNAME_ARG + " can not be blank.");
			return null;
		}
		return username;
	}

	/**
	 * Registers {@value #PASSWORD_ARG} and the {@value #PASSWORD_PROMPT_ARG} prompt flag for the end entity's
	 * enrollment password. Both are optional.
	 */
	protected void registerEndEntityPasswordParameter(final String description) {
		registerSecretParameter(PASSWORD_ARG, PASSWORD_PROMPT_ARG, "End entity password", false, description);
	}

	/** Registers the mandatory {@value #TOKEN_ARG} option. */
	protected void registerTokenParameter(final String description) {
		registerMandatoryArgument(TOKEN_ARG, "token type", description + " One of " + String.join(", ", TOKEN_TYPES) + ".");
	}

	/** Registers the mandatory {@value #STATUS_ARG} option. */
	protected void registerStatusParameter(final String description) {
		registerMandatoryArgument(STATUS_ARG, "status", description + " One of " + String.join(", ", STATUSES) + ".");
	}

	/**
	 * Reads an option that must be one of a fixed list of names, in any case.
	 *
	 * @return the value in upper case, or null if it is not one of the names (the error has been logged)
	 */
	protected String readChoice(final ParameterContainer parameters, final String argument, final List<String> choices) {
		final String value = StringUtils.trimToEmpty(parameters.get(argument)).toUpperCase(Locale.ROOT);
		if (!choices.contains(value)) {
			getLogger().error(argument + " must be one of " + String.join(", ", choices) + ", but was '"
					+ parameters.get(argument) + "'.");
			return null;
		}
		return value;
	}

	/**
	 * Builds the path of an operation on one end entity, such as <code>/v1/endentity/{endentity_name}/revoke</code>.
	 *
	 * @param operation the operation, or null for the end entity itself
	 */
	protected static String toEndEntityPath(final String username, final String operation) {
		return V1_PATH + "/" + encodePathSegment(username) + (operation == null ? "" : "/" + operation);
	}

	/**
	 * Reports a response that is not a plain success: waiting for approval, not modified, or an error.
	 *
	 * @return {@link CommandResult#FUNCTIONAL_FAILURE}
	 */
	protected CommandResult reportNotDone(final RestResponse response) {
		if (isWaitingForApproval(response)) {
			// For end entity operations, EJBCA carries out the change itself once the request is approved
			return reportWaitingForApproval(response, requestId -> "When it has been approved, EJBCA makes the change. "
					+ "Run 'approval status --requestid " + requestId + "' to check.");
		}
		if (response.getStatusCode() == NOT_MODIFIED) {
			getLogger().error("EJBCA did not change the end entity (HTTP status 304). EJBCA also answers this when the end "
					+ "entity does not exist; check with 'endentity search " + USERNAME_ARG + " <username>'.");
			return CommandResult.FUNCTIONAL_FAILURE;
		}
		return reportFailure(response);
	}

	/**
	 * @return true if the response is a success that needs no more handling: a 2xx other than waiting for approval
	 */
	protected static boolean isDone(final RestResponse response) {
		return response.isSuccess() && !isWaitingForApproval(response);
	}
}
