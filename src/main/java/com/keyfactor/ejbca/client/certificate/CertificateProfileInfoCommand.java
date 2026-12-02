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

import java.util.Objects;

import org.apache.log4j.Logger;
import org.ejbca.ui.cli.infrastructure.command.CommandResult;
import org.ejbca.ui.cli.infrastructure.parameter.ParameterContainer;

import com.google.gson.JsonObject;
import com.google.gson.JsonParseException;
import com.keyfactor.ejbca.client.JsonUtil;
import com.keyfactor.ejbca.client.RestCallException;
import com.keyfactor.ejbca.client.RestResponse;

/**
 * Shows what a certificate profile allows, through /v2/certificate/profile/{profile_name}.
 */
public class CertificateProfileInfoCommand extends CertificateCommandBase {

	private static final Logger log = Logger.getLogger(CertificateProfileInfoCommand.class);

	private static final String NAME_ARG = "--name";

	{
		registerMandatoryArgument(NAME_ARG, "Certificate Profile Name", "Name of the certificate profile.");
		registerJsonOutputParameter();
	}

	@Override
	protected CommandResult execute(final ParameterContainer parameters) {
		final String name = parameters.get(NAME_ARG);
		final RestResponse response;
		try {
			response = get(V2_PATH + "/profile/" + encodePathSegment(name));
		} catch (RestCallException e) {
			log.error(e.getMessage());
			return CommandResult.FUNCTIONAL_FAILURE;
		}
		if (!response.isSuccess()) {
			return reportFailure(response);
		}
		if (isJsonOutput()) {
			log.info(response.getBody());
			return CommandResult.SUCCESS;
		}
		try {
			final JsonObject profile = response.getBodyAsJsonObject();
			log.info("Certificate profile: " + name + " (ID " + JsonUtil.getLong(profile, "certificate_profile_id") + ")");
			log.info("Available CAs: " + joinArray(profile, "available_cas"));
			log.info("Key algorithms: " + joinArray(profile, "available_key_algs"));
			if (profile.has("available_alt_key_algs")) {
				log.info("Alternative key algorithms: " + joinArray(profile, "available_alt_key_algs"));
			}
			// "lenghts" is how EJBCA spells it
			log.info("Key lengths: " + joinArray(profile, "available_bit_lenghts"));
			log.info("ECDSA curves: " + joinArray(profile, "available_ecdsa_curves"));
			log.info("Key usages: " + joinArray(profile, "key_usages"));
			log.info("Extended key usages: " + joinArray(profile, "extended_key_usages"));
			log.info("Validity: " + Objects.toString(JsonUtil.getString(profile, "validity"), "-"));
			final Boolean separateComponents = JsonUtil.getBoolean(profile, "allow_separate_composite_kem_components");
			if (separateComponents != null) {
				log.info("Allows separate composite ML-KEM component keys: " + separateComponents);
			}
		} catch (JsonParseException | IllegalStateException | UnsupportedOperationException e) {
			log.error("Could not read the certificate profile response: " + e.getMessage());
			return CommandResult.FUNCTIONAL_FAILURE;
		}
		return CommandResult.SUCCESS;
	}

	@Override
	public String getMainCommand() {
		return "profile";
	}

	@Override
	public String getCommandDescription() {
		return "Show the CAs, key algorithms, key usages and validity a certificate profile allows.";
	}

	@Override
	public String getFullHelpText() {
		return getCommandDescription() + " Key usages are printed as the numbers EJBCA uses for them.";
	}

	@Override
	protected Logger getLogger() {
		return log;
	}
}
