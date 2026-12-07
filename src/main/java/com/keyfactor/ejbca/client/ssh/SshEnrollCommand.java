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
package com.keyfactor.ejbca.client.ssh;

import java.nio.charset.StandardCharsets;
import java.util.Base64;

import org.apache.commons.lang3.StringUtils;
import org.apache.log4j.Logger;
import org.ejbca.ui.cli.infrastructure.command.CommandResult;
import org.ejbca.ui.cli.infrastructure.parameter.ParameterContainer;

import com.google.gson.JsonArray;
import com.google.gson.JsonObject;
import com.google.gson.JsonParseException;
import com.keyfactor.ejbca.client.JsonUtil;
import com.keyfactor.ejbca.client.RestCallException;
import com.keyfactor.ejbca.client.RestResponse;

/**
 * Enrolls for an SSH certificate for an OpenSSH public key, through /v1/ssh/certificaterequest. EJBCA creates the end
 * entity, or updates it if the username exists, and issues the certificate in the same call.
 */
public class SshEnrollCommand extends SshCommandBase {

	private static final Logger log = Logger.getLogger(SshEnrollCommand.class);

	private static final String PUBKEY_ARG = "--pubkey";
	private static final String KEY_ID_ARG = "--keyid";
	private static final String USERNAME_ARG = "--username";
	private static final String PASSWORD_ARG = "--password";
	private static final String PASSWORD_PROMPT_ARG = "-p";
	private static final String END_ENTITY_PROFILE_ARG = "--endentityprofile";
	private static final String CERTIFICATE_PROFILE_ARG = "--certificateprofile";
	private static final String PRINCIPALS_ARG = "--principals";
	private static final String COMMENT_ARG = "--comment";
	private static final String FORCE_COMMAND_ARG = "--forcecommand";
	private static final String SOURCE_ADDRESS_ARG = "--sourceaddress";
	private static final String NOT_BEFORE_ARG = "--notbefore";
	private static final String NOT_AFTER_ARG = "--notafter";

	private static final String RFC4716_BEGIN = "---- BEGIN SSH2 PUBLIC KEY ----";
	private static final int INTERNAL_SERVER_ERROR = 500;

	private static final String DATE_HELP =" An ISO 8601 date and time, for example 2026-06-15T14:07:09Z or "
			+ "2026-06-15T16:07:09+02:00.";

	{
		registerMandatoryArgument(PUBKEY_ARG, "filename",
				"File with the OpenSSH public key to certify, in the one-line format ssh-keygen writes, for example "
						+ "id_ed25519.pub. EJBCA does not read RFC 4716 files (---- BEGIN SSH2 PUBLIC KEY ----).");
		registerMandatoryArgument(KEY_ID_ARG, "Key ID",
				"Key ID of the certificate, which sshd logs when the certificate is used.");
		registerMandatoryArgument(USERNAME_ARG, "Username",
				"Username of the end entity. It is created if it does not exist, and updated if it does, with the "
						+ "password given here.");
		registerSecretParameter(PASSWORD_ARG, PASSWORD_PROMPT_ARG, "End entity password", true,
				"Enrollment password of the end entity.");
		registerMandatoryArgument(END_ENTITY_PROFILE_ARG, "End entity profile",
				"Name of the end entity profile. The name is case sensitive.");
		registerOptionalArgument(CERTIFICATE_PROFILE_ARG, "Certificate profile",
				"Name of the SSH certificate profile. The name is case sensitive. Default: the end entity profile's "
						+ "default certificate profile.");
		registerOptionalArgument(CA_ARG, "CA name",
				"Name of the SSH CA. The name is case sensitive. Default: the end entity profile's default CA.");
		registerOptionalArgument(PRINCIPALS_ARG, "p1,p2,...",
				"Comma-separated principals: user names for a user certificate, host names for a host certificate. "
						+ "The end entity profile needs an SSH principal field for each one.");
		registerOptionalArgument(COMMENT_ARG, "Comment", "Comment at the end of the certificate line.");
		registerOptionalArgument(FORCE_COMMAND_ARG, "Command",
				"Critical option force-command: the only command the certificate may run.");
		registerOptionalArgument(SOURCE_ADDRESS_ARG, "CIDR list",
				"Critical option source-address: comma-separated addresses the certificate may be used from, for "
						+ "example 192.0.2.0/24,198.51.100.7/32.");
		registerOptionalArgument(NOT_BEFORE_ARG, "date", "Start of the certificate's validity." + DATE_HELP);
		registerOptionalArgument(NOT_AFTER_ARG, "date", "End of the certificate's validity." + DATE_HELP);
		registerOutParameter("File to write the certificate to, for example id_ed25519-cert.pub.");
	}

	@Override
	protected CommandResult execute(final ParameterContainer parameters) {
		for (final String argument : new String[] { KEY_ID_ARG, USERNAME_ARG, END_ENTITY_PROFILE_ARG }) {
			if (StringUtils.isBlank(parameters.get(argument))) {
				log.error(argument + " can not be blank.");
				return CommandResult.CLI_FAILURE;
			}
		}
		if (!checkOutFile(parameters)) {
			return CommandResult.CLI_FAILURE;
		}
		final String publicKeyFile = parameters.get(PUBKEY_ARG);
		if (isOutFile(parameters, publicKeyFile)) {
			log.error(OUT_ARG + " is the same file as " + PUBKEY_ARG + ", which would be replaced by the certificate. "
					+ "Write the certificate to <key>-cert.pub instead.");
			return CommandResult.CLI_FAILURE;
		}
		final String publicKey = readTextFile(publicKeyFile);
		if (publicKey == null) {
			return CommandResult.CLI_FAILURE;
		}
		if (publicKey.trim().startsWith(RFC4716_BEGIN)) {
			// EJBCA only reads the one-line OpenSSH format, and answers an RFC 4716 file with a generic 500
			log.error(PUBKEY_ARG + " " + publicKeyFile + " is in RFC 4716 format, which EJBCA does not read. Convert it "
					+ "to the OpenSSH format with: ssh-keygen -i -f " + publicKeyFile);
			return CommandResult.CLI_FAILURE;
		}
		final JsonObject request = new JsonObject();
		request.addProperty("end_entity_profile", parameters.get(END_ENTITY_PROFILE_ARG));
		addIfNotBlank(request, "certificate_profile", parameters.get(CERTIFICATE_PROFILE_ARG));
		addIfNotBlank(request, "certificate_authority", parameters.get(CA_ARG));
		request.addProperty("key_id", parameters.get(KEY_ID_ARG));
		addIfNotBlank(request, "comment", parameters.get(COMMENT_ARG));
		request.addProperty("public_key", publicKey.trim());
		// EJBCA reads principals without a null check, so it is sent even when it is empty
		final JsonArray principalList = new JsonArray();
		final String principals = parameters.get(PRINCIPALS_ARG);
		if (principals != null) {
			for (final String principal : principals.split(",")) {
				if (!principal.isBlank()) {
					principalList.add(principal.trim());
				}
			}
			if (principalList.isEmpty()) {
				log.error(PRINCIPALS_ARG + " must name at least one principal.");
				return CommandResult.CLI_FAILURE;
			}
		}
		request.add("principals", principalList);
		final JsonObject criticalOptions = new JsonObject();
		addIfNotBlank(criticalOptions, "force_command", parameters.get(FORCE_COMMAND_ARG));
		addIfNotBlank(criticalOptions, "source_address", parameters.get(SOURCE_ADDRESS_ARG));
		if (!criticalOptions.isEmpty()) {
			request.add("critical_options", criticalOptions);
		}
		request.addProperty("username", parameters.get(USERNAME_ARG));
		request.addProperty("password", parameters.get(PASSWORD_ARG));
		// EJBCA parses the dates and answers 400 for an invalid one
		addIfNotBlank(request, "not_before", parameters.get(NOT_BEFORE_ARG));
		addIfNotBlank(request, "not_after", parameters.get(NOT_AFTER_ARG));

		final RestResponse response;
		try {
			response = post(PATH + "/certificaterequest", request);
		} catch (RestCallException e) {
			log.error(e.getMessage());
			return CommandResult.FUNCTIONAL_FAILURE;
		}
		if (isWaitingForApproval(response)) {
			// Not seen in QA: EJBCA may answer a profile that needs approval with 400 instead
			return reportWaitingForApproval(response,
					requestId -> "Check it with: approval status --requestid " + requestId + ". No certificate was issued.");
		}
		if (!response.isSuccess()) {
			final CommandResult result = reportFailure(response);
			if (response.getStatusCode() == INTERNAL_SERVER_ERROR) {
				// EJBCA answers a public key it can not parse with a generic 500
				log.error("Check that " + PUBKEY_ARG + " " + publicKeyFile + " holds a valid OpenSSH public key.");
			}
			return result;
		}
		if (isJsonOutput()) {
			log.info(response.getBody());
			return CommandResult.SUCCESS;
		}
		final String certificate;
		try {
			final String encoded = JsonUtil.getString(response.getBodyAsJsonObject(), "certificate");
			if (StringUtils.isBlank(encoded)) {
				log.error("EJBCA's response does not contain a certificate.");
				return CommandResult.FUNCTIONAL_FAILURE;
			}
			// The base64 decodes to the certificate line itself, "<type>-cert-v01@openssh.com AAAA... [comment]"
			certificate = new String(Base64.getDecoder().decode(encoded), StandardCharsets.UTF_8).trim();
		} catch (JsonParseException | IllegalStateException | UnsupportedOperationException
				| IllegalArgumentException e) {
			log.error("Could not read the certificate response: " + e.getMessage());
			return CommandResult.FUNCTIONAL_FAILURE;
		}
		return writeLine(parameters, certificate, "SSH certificate");
	}

	private static void addIfNotBlank(final JsonObject json, final String memberName, final String value) {
		if (!StringUtils.isBlank(value)) {
			json.addProperty(memberName, value.trim());
		}
	}

	@Override
	public String getMainCommand() {
		return "enroll";
	}

	@Override
	public String getCommandDescription() {
		return "Enroll for an SSH certificate for an OpenSSH public key.";
	}

	@Override
	public String getFullHelpText() {
		return getCommandDescription() + " EJBCA creates the end entity, or updates it if the username exists, and "
				+ "issues the certificate in one call. ssh-keygen and ssh look for the certificate next to the key, as "
				+ "<key>-cert.pub, so write it with " + OUT_ARG + " id_ed25519-cert.pub for the key id_ed25519.pub. "
				+ "Check it with ssh-keygen -L -f id_ed25519-cert.pub. EJBCA only finds profiles and CAs you are "
				+ "authorized to, and answers HTTP status 400 both for a wrong name and for a certificate profile that "
				+ "is not available in the end entity profile. More principals than the end entity profile has SSH "
				+ "principal fields also give 400, and a public key EJBCA can not read gives 500. The certificate "
				+ "profile decides whether " + NOT_BEFORE_ARG + " and " + NOT_AFTER_ARG + " are used, and the "
				+ "validity never goes past the CA's." + ENTERPRISE_HELP;
	}

	@Override
	protected Logger getLogger() {
		return log;
	}
}
