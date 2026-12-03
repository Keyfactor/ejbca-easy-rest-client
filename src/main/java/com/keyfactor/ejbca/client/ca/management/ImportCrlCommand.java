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
package com.keyfactor.ejbca.client.ca.management;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.NoSuchFileException;
import java.nio.file.Path;
import java.security.cert.CRLException;
import java.security.cert.X509CRL;

import org.apache.commons.lang3.StringUtils;
import org.apache.http.entity.ContentType;
import org.apache.http.entity.mime.MultipartEntityBuilder;
import org.apache.log4j.Logger;
import org.ejbca.ui.cli.infrastructure.command.CommandResult;
import org.ejbca.ui.cli.infrastructure.parameter.Parameter;
import org.ejbca.ui.cli.infrastructure.parameter.ParameterContainer;
import org.ejbca.ui.cli.infrastructure.parameter.enums.MandatoryMode;
import org.ejbca.ui.cli.infrastructure.parameter.enums.ParameterMode;
import org.ejbca.ui.cli.infrastructure.parameter.enums.StandaloneMode;

import com.keyfactor.ejbca.client.RestCallException;
import com.keyfactor.ejbca.client.RestResponse;
import com.keyfactor.util.CertTools;

/**
 * Imports a CRL for a CA on the EJBCA instance, through /v1/ca/{issuer_dn}/importcrl.
 */
public class ImportCrlCommand extends CaCommandBase {

	private static final Logger log = Logger.getLogger(ImportCrlCommand.class);

	private static final String ISSUER_DN_ARG = "--issuerdn";
	private static final String CRL_ARG = "--crl";
	private static final String PARTITION_ARG = "--partition";
	private static final int INTERNAL_SERVER_ERROR = 500;

	{
		registerParameter(new Parameter(ISSUER_DN_ARG, "Issuer DN", MandatoryMode.MANDATORY, StandaloneMode.FORBID,
				ParameterMode.ARGUMENT,
				"Subject DN of the CA that issued the CRL, written exactly as EJBCA shows it, for example "
						+ "\"CN=Example CA,O=Example,C=SE\"."));
		registerParameter(new Parameter(CRL_ARG, "filename", MandatoryMode.MANDATORY, StandaloneMode.FORBID,
				ParameterMode.ARGUMENT, "The CRL file, in DER or PEM format."));
		registerParameter(new Parameter(PARTITION_ARG, "index", MandatoryMode.OPTIONAL, StandaloneMode.FORBID,
				ParameterMode.ARGUMENT, "CRL partition index, 0 or greater. Default: 0, the CA's only or main CRL."));
	}

	@Override
	protected CommandResult execute(final ParameterContainer parameters) {
		final String issuerDn = parameters.get(ISSUER_DN_ARG);
		if (StringUtils.isBlank(issuerDn)) {
			log.error(ISSUER_DN_ARG + " can not be empty.");
			return CommandResult.CLI_FAILURE;
		}
		final Integer partition = readPartition(parameters.get(PARTITION_ARG));
		if (partition == null) {
			return CommandResult.CLI_FAILURE;
		}
		final byte[] crl = readCrl(parameters.get(CRL_ARG));
		if (crl == null) {
			return CommandResult.CLI_FAILURE;
		}
		// crlPartitionIndex is always sent: EJBCA reads it without checking that it is there
		final MultipartEntityBuilder form = MultipartEntityBuilder.create()
				.addTextBody("crlPartitionIndex", Integer.toString(partition))
				.addBinaryBody("crlFile", crl, ContentType.APPLICATION_OCTET_STREAM, "crl.der");
		final RestResponse response;
		try {
			response = post("/v1/ca/" + encodePathSegment(issuerDn) + "/importcrl", form);
		} catch (RestCallException e) {
			log.error(e.getMessage());
			return CommandResult.FUNCTIONAL_FAILURE;
		}
		if (!response.isSuccess()) {
			final CommandResult result = reportFailure(response);
			if (response.getStatusCode() == INTERNAL_SERVER_ERROR) {
				// EJBCA checks the CRL number per partition, but stores CRLs by fingerprint, so this is a duplicate key
				log.error("If this CRL has already been imported for another partition, EJBCA can not import it again. "
						+ "See the server log for the cause.");
			}
			return result;
		}
		log.info("Imported the CRL for CA '" + issuerDn + "'" + (partition == 0 ? "" : ", partition " + partition) + ".");
		return CommandResult.SUCCESS;
	}

	/**
	 * @return the partition index, 0 if none was given, or null if it is not a number of 0 or greater (the error has
	 *         been logged)
	 */
	private Integer readPartition(final String value) {
		if (value == null) {
			return 0;
		}
		try {
			final int partition = Integer.parseInt(value.trim());
			if (partition >= 0) {
				return partition;
			}
		} catch (NumberFormatException e) {
			// Reported below
		}
		log.error(PARTITION_ARG + " must be a number of 0 or greater, not '" + value + "'.");
		return null;
	}

	/**
	 * Reads a CRL file. EJBCA only accepts DER, so a PEM CRL is converted.
	 *
	 * @return the DER encoded CRL, or null if the file can not be read or is not a CRL (the error has been logged)
	 */
	private byte[] readCrl(final String fileName) {
		final byte[] content;
		try {
			content = Files.readAllBytes(Path.of(fileName));
		} catch (NoSuchFileException e) {
			log.error("CRL file " + fileName + " was not found.");
			return null;
		} catch (IOException e) {
			log.error("CRL file " + fileName + " can not be read: " + e.getMessage());
			return null;
		}
		try {
			// Parsed with BouncyCastle, as EJBCA does, so any CRL that EJBCA can read is accepted. Reads DER and PEM.
			final X509CRL crl = CertTools.getCRLfromByteArray(content);
			if (crl != null) {
				return crl.getEncoded();
			}
		} catch (CRLException | ClassCastException e) {
			// Reported below
		}
		log.error("CRL file " + fileName + " does not contain a DER or PEM encoded CRL.");
		return null;
	}

	@Override
	public String getMainCommand() {
		return "importcrl";
	}

	@Override
	public String getCommandDescription() {
		return "Import a CRL for a CA.";
	}

	@Override
	public String getFullHelpText() {
		return getCommandDescription() + " The CA must be known to this EJBCA instance, for example an external CA "
				+ "whose CRLs are issued elsewhere. The CRL must be issued by the CA given with " + ISSUER_DN_ARG
				+ ", and its CRL number must be higher than that of the last CRL EJBCA has for the CA and partition. "
				+ "A CRL that has already been imported for another partition can not be imported again; EJBCA "
				+ "then answers with HTTP status 500.";
	}

	@Override
	protected Logger getLogger() {
		return log;
	}
}
