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
package com.keyfactor.ejbca.client.certificate;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.NoSuchFileException;
import java.nio.file.Path;
import java.util.Base64;

import org.apache.log4j.Logger;
import org.ejbca.ui.cli.infrastructure.command.CommandResult;
import org.ejbca.ui.cli.infrastructure.parameter.ParameterContainer;

import com.google.gson.JsonArray;
import com.google.gson.JsonElement;
import com.google.gson.JsonObject;
import com.google.gson.JsonParseException;
import com.keyfactor.ejbca.client.JsonUtil;
import com.keyfactor.ejbca.client.RestCallException;
import com.keyfactor.ejbca.client.RestResponse;

/**
 * Imports a PKCS#12 keystore into EJBCA, so that a CA takes over management of its key, through
 * /v2/certificate/{issuer_dn}/keyimport.
 */
public class KeyImportCommand extends CertificateCommandBase {

	private static final Logger log = Logger.getLogger(KeyImportCommand.class);

	private static final String KEYSTORE_ARG = "--keystore";
	private static final String KEYSTORE_PASSWORD_ARG = "--keystorepass";
	private static final String KEYSTORE_PASSWORD_PROMPT_ARG = "-ksp";

	/** EJBCA's status for a request where some keystores were imported and some were not. */
	private static final int MULTI_STATUS = 207;

	{
		registerMandatoryArgument(ISSUER_ARG, "CA subject DN", "Subject DN of the CA that will manage the key.");
		registerMandatoryArgument(CERTIFICATE_PROFILE_ARG, "Certificate Profile Name", "Certificate profile name.");
		registerMandatoryArgument(END_ENTITY_PROFILE_ARG, "End Entity Profile Name", "End entity profile name.");
		registerMandatoryArgument(KEYSTORE_ARG, "filename", "The PKCS#12 keystore to import.");
		registerMandatoryArgument(USERNAME_ARG, "Username", "Username of the end entity the keystore belongs to.");
		registerSecretParameter(KEYSTORE_PASSWORD_ARG, KEYSTORE_PASSWORD_PROMPT_ARG, "Keystore password", true,
				"Password of the keystore.");
		registerJsonOutputParameter();
	}

	@Override
	protected CommandResult execute(final ParameterContainer parameters) {
		final String keystoreFile = parameters.get(KEYSTORE_ARG);
		final byte[] keystore;
		try {
			keystore = Files.readAllBytes(Path.of(keystoreFile));
		} catch (NoSuchFileException e) {
			log.error("Keystore " + keystoreFile + " was not found.");
			return CommandResult.CLI_FAILURE;
		} catch (IOException e) {
			log.error("Keystore " + keystoreFile + " can not be read: " + e.getMessage());
			return CommandResult.CLI_FAILURE;
		}
		final String username = parameters.get(USERNAME_ARG);
		final JsonObject entry = new JsonObject();
		entry.addProperty("username", username);
		entry.addProperty("keystore", Base64.getEncoder().encodeToString(keystore));
		entry.addProperty("password", parameters.get(KEYSTORE_PASSWORD_ARG));
		final JsonArray keystores = new JsonArray();
		keystores.add(entry);
		final JsonObject request = new JsonObject();
		request.addProperty("certificate_profile_name", parameters.get(CERTIFICATE_PROFILE_ARG));
		request.addProperty("end_entity_profile_name", parameters.get(END_ENTITY_PROFILE_ARG));
		request.add("keystores", keystores);

		final RestResponse response;
		try {
			response = post(V2_PATH + "/" + encodePathSegment(parameters.get(ISSUER_ARG)) + "/keyimport", request);
		} catch (RestCallException e) {
			log.error(e.getMessage());
			return CommandResult.FUNCTIONAL_FAILURE;
		}
		if (!response.isSuccess()) {
			return reportFailure(response);
		}
		if (isJsonOutput()) {
			log.info(response.getBody());
		} else if (response.getStatusCode() != MULTI_STATUS) {
			log.info("The keystore for " + username + " was imported.");
		} else {
			reportImportFailures(response);
		}
		return response.getStatusCode() == MULTI_STATUS ? CommandResult.FUNCTIONAL_FAILURE : CommandResult.SUCCESS;
	}

	private void reportImportFailures(final RestResponse response) {
		try {
			final JsonObject json = response.getBodyAsJsonObject();
			final JsonElement failures = json.get("key_import_failures");
			if (failures == null || failures.isJsonNull() || failures.getAsJsonArray().isEmpty()) {
				log.error("The keystore was not imported: " + JsonUtil.getString(json, "message"));
				return;
			}
			for (final JsonElement failure : failures.getAsJsonArray()) {
				final JsonObject failureObject = failure.getAsJsonObject();
				log.error("The keystore for " + JsonUtil.getString(failureObject, "username") + " was not imported: "
						+ JsonUtil.getString(failureObject, "reason"));
			}
		} catch (JsonParseException | IllegalStateException | UnsupportedOperationException e) {
			log.error("The keystore was not imported, and the response could not be read: " + e.getMessage());
		}
	}

	@Override
	public String getMainCommand() {
		return "keyimport";
	}

	@Override
	public String getCommandDescription() {
		return "Import a PKCS#12 keystore, so that a CA takes over management of its key.";
	}

	@Override
	public String getFullHelpText() {
		return getCommandDescription() + " Imports one keystore per run. Not supported when EJBCA uses local key "
				+ "generation for key recovery.";
	}

	@Override
	protected Logger getLogger() {
		return log;
	}
}
