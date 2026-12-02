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

import org.apache.log4j.Logger;
import org.ejbca.ui.cli.infrastructure.command.CommandResult;
import org.ejbca.ui.cli.infrastructure.parameter.ParameterContainer;

import com.google.gson.JsonObject;
import com.keyfactor.ejbca.client.RestCallException;
import com.keyfactor.ejbca.client.RestResponse;

/**
 * Enrolls an existing end entity for a composite ML-KEM certificate from separate ML-KEM and traditional public keys,
 * through /v2/certificate/enrollcompositekem.
 */
public class EnrollCompositeKemCommand extends CertificateCommandBase {

	private static final Logger log = Logger.getLogger(EnrollCompositeKemCommand.class);

	private static final String MLKEM_PUBLIC_KEY_ARG = "--mlkempublickey";
	private static final String TRADITIONAL_PUBLIC_KEY_ARG = "--traditionalpublickey";

	{
		registerMandatoryArgument(KEY_ALGORITHM_ARG, "Key algorithm",
				"Composite ML-KEM key algorithm, for example MLKEM768-ECDH-P256-SHA3-256.");
		registerMandatoryArgument(MLKEM_PUBLIC_KEY_ARG, "filename",
				"File with the ML-KEM public key, as a PEM or base64 encoded SubjectPublicKeyInfo.");
		registerMandatoryArgument(TRADITIONAL_PUBLIC_KEY_ARG, "filename",
				"File with the RSA, ECDH, X25519 or X448 public key, as a PEM or base64 encoded SubjectPublicKeyInfo.");
		registerMandatoryArgument(USERNAME_ARG, "Username", "Username of an existing end entity.");
		registerEndEntityPasswordParameter("Enrollment password of the end entity.");
		registerMandatoryArgument(CA_ARG, "CA Name", "Name of the end entity's CA.");
		registerFlag(INCLUDE_CHAIN_ARG, "Set this flag to also write the CA certificate chain.");
		registerDestinationParameter();
	}

	@Override
	protected CommandResult execute(final ParameterContainer parameters) {
		final String mlkemPublicKey = readTextFile(parameters.get(MLKEM_PUBLIC_KEY_ARG));
		final String traditionalPublicKey = readTextFile(parameters.get(TRADITIONAL_PUBLIC_KEY_ARG));
		if (mlkemPublicKey == null || traditionalPublicKey == null) {
			return CommandResult.CLI_FAILURE;
		}
		final String username = parameters.get(USERNAME_ARG);
		final JsonObject request = new JsonObject();
		request.addProperty("key_algorithm", parameters.get(KEY_ALGORITHM_ARG));
		request.addProperty("mlkem_public_key", mlkemPublicKey);
		request.addProperty("traditional_public_key", traditionalPublicKey);
		request.addProperty("username", username);
		request.addProperty("password", parameters.get(PASSWORD_ARG));
		request.addProperty("certificate_authority_name", parameters.get(CA_ARG));
		request.addProperty("include_chain", parameters.containsKey(INCLUDE_CHAIN_ARG));
		final RestResponse response;
		try {
			response = post(V2_PATH + "/enrollcompositekem", request);
		} catch (RestCallException e) {
			log.error(e.getMessage());
			return CommandResult.FUNCTIONAL_FAILURE;
		}
		if (!response.isSuccess()) {
			return reportFailure(response);
		}
		return writeEnrollmentResponse(response, username);
	}

	@Override
	public String getMainCommand() {
		return "enrollcompositekem";
	}

	@Override
	public String getCommandDescription() {
		return "Enroll an existing end entity for a composite ML-KEM certificate from separate component public keys.";
	}

	@Override
	public String getFullHelpText() {
		return getCommandDescription() + " The certificate profile must allow separate composite ML-KEM component keys. "
				+ "Enrolling this way does not conform to section 9.3 of draft-ietf-lamps-pq-composite-kem, which "
				+ "requires the component keys to be generated for the composite and never used elsewhere. To enroll a "
				+ "key that is already a composite ML-KEM public key, use 'certificate request' with "
				+ REQUEST_TYPE_ARG + " PUBLICKEY. The certificate is written to <username>.pem in the destination "
				+ "directory. " + SAFE_FILE_NAME_HELP;
	}

	@Override
	protected Logger getLogger() {
		return log;
	}
}
