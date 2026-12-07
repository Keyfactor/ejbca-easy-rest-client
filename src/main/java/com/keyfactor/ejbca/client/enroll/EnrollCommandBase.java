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
package com.keyfactor.ejbca.client.enroll;

import java.io.BufferedReader;
import java.io.File;
import java.io.FileOutputStream;
import java.io.FileReader;
import java.io.IOException;
import java.io.StringWriter;
import java.util.List;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.cert.CertificateEncodingException;
import java.security.cert.CertificateParsingException;
import java.security.cert.X509Certificate;
import java.security.interfaces.RSAPublicKey;

import org.apache.commons.lang3.StringUtils;
import org.apache.log4j.Logger;
import org.bouncycastle.asn1.ASN1EncodableVector;
import org.bouncycastle.asn1.DERSequence;
import org.bouncycastle.asn1.DERSet;
import org.bouncycastle.asn1.pkcs.PKCSObjectIdentifiers;
import org.bouncycastle.asn1.x500.X500Name;
import org.bouncycastle.asn1.x509.Extension;
import org.bouncycastle.asn1.x509.Extensions;
import org.bouncycastle.asn1.x509.ExtensionsGenerator;
import org.bouncycastle.asn1.x509.GeneralNames;
import org.bouncycastle.jce.provider.BouncyCastleProvider;
import org.bouncycastle.openssl.jcajce.JcaPEMWriter;
import org.bouncycastle.operator.OperatorCreationException;
import org.bouncycastle.pkcs.PKCS10CertificationRequest;
import org.ejbca.ui.cli.infrastructure.command.CommandResult;
import org.ejbca.ui.cli.infrastructure.parameter.Parameter;
import org.ejbca.ui.cli.infrastructure.parameter.ParameterContainer;
import org.ejbca.ui.cli.infrastructure.parameter.enums.MandatoryMode;
import org.ejbca.ui.cli.infrastructure.parameter.enums.ParameterMode;
import org.ejbca.ui.cli.infrastructure.parameter.enums.StandaloneMode;
import com.google.gson.JsonObject;
import com.google.gson.JsonParseException;

import com.keyfactor.ejbca.client.ErceCommandBase;
import com.keyfactor.ejbca.client.ErceRestCommandBase;
import com.keyfactor.ejbca.client.JsonUtil;
import com.keyfactor.ejbca.client.RestCallException;
import com.keyfactor.ejbca.client.RestResponse;
import com.keyfactor.util.Base64;
import com.keyfactor.util.CertTools;
import com.keyfactor.util.certificate.DnComponents;
import com.keyfactor.util.crypto.algorithm.AlgorithmTools;


public abstract class EnrollCommandBase extends ErceRestCommandBase {

	private static final Logger log = Logger.getLogger(ErceCommandBase.class);
	
	private static final String MAINCOMMAND = "enroll";

	private static final String COMMAND_PATH = "/v1/certificate/pkcs10enroll";

	
	protected  static final String DESTINATION_ARG = "--destination";
	
	private static final String SDN_ARG = "--subjectdn";
	private static final String SAN_ARG = "--subjectaltname";
	private static final String CERTIFICATE_PROFILE_ARGS = "--certificateprofile";
	private static final String END_ENTITY_PROFILE_ARGS = "--endentityprofile";
	private static final String CA_ARG = "--ca";
	private static final String USERNAME_ARGS = "--username";
	private static final String USERPASS_ARGS = "--password";
	private static final String USERPASS_PROMTP_ARGS = "-p";

	private File destination;	
	private X509Certificate certificate;
	private String username;
	private String password;
	private boolean approvalPending;
	
	{
		registerDefaultParameters();
	}

	private void registerDefaultParameters() {
		registerParameter(new Parameter(CA_ARG, "CA Name", MandatoryMode.MANDATORY, StandaloneMode.FORBID,
				ParameterMode.ARGUMENT, "Certificate Authority name"));
		registerParameter(new Parameter(END_ENTITY_PROFILE_ARGS, "End Entity Profile Name", MandatoryMode.MANDATORY,
				StandaloneMode.FORBID, ParameterMode.ARGUMENT, "End Entity Profile Name"));
		registerParameter(new Parameter(CERTIFICATE_PROFILE_ARGS, "Certificate Profile Name", MandatoryMode.MANDATORY,
				StandaloneMode.FORBID, ParameterMode.ARGUMENT, "Certificate Profile Name"));
		registerParameter(new Parameter(SDN_ARG, "Subject DN", MandatoryMode.MANDATORY, StandaloneMode.FORBID,
				ParameterMode.ARGUMENT, "Requested Subject DN of the enrolled user."));
		registerParameter(new Parameter(SAN_ARG, "Subject Alt Name", MandatoryMode.MANDATORY, StandaloneMode.FORBID,
				ParameterMode.ARGUMENT, "Requested Subject Alternative name of the enrolled user."));
		registerParameter(new Parameter(USERNAME_ARGS, "Username", MandatoryMode.MANDATORY, StandaloneMode.FORBID,
				ParameterMode.ARGUMENT, "Username for the end entity"));
		registerParameter(new Parameter(USERPASS_ARGS, "Enrollment Password", MandatoryMode.OPTIONAL,
				StandaloneMode.FORBID, ParameterMode.ARGUMENT, "Enrollment Password for the enrolled end entity."));
		registerParameter(new Parameter(USERPASS_PROMTP_ARGS, "", MandatoryMode.OPTIONAL,
				StandaloneMode.FORBID, ParameterMode.PASSWORD,
				"Set this flag to be prompted for the Enrollment password"));
		registerParameter(new Parameter(DESTINATION_ARG, "directory", MandatoryMode.OPTIONAL, StandaloneMode.FORBID,
				ParameterMode.ARGUMENT, "Destination directory. Optional, pwd will be used if left out."));
	}

	@Override
	protected CommandResult execute(ParameterContainer parameters) {
		final String subjectAltName = parameters.get(SAN_ARG);
		final String endEntityProfileName = parameters.get(END_ENTITY_PROFILE_ARGS);
		final String certificateProfileName = parameters.get(CERTIFICATE_PROFILE_ARGS);
		final String caName = parameters.get(CA_ARG);
		final String subjectDn = parameters.get(SDN_ARG);
		username = parameters.get(USERNAME_ARGS);
		
		if (parameters.containsKey(USERPASS_ARGS)) {
			password = parameters.get(USERPASS_ARGS);
			parameters.remove(USERPASS_ARGS);
			if (password.startsWith("file:") && (password.length() > 5)) {
				final String fileName = password.substring(5);
				// Read the password file and just take the first line as being the password
				try {
					BufferedReader br = new BufferedReader(new FileReader(fileName));
					password = br.readLine();
					br.close();
					if (password != null) {
						// Trim it, it's so easy for people to include spaces after a line, and a
						// password should never end with a space
						password = password.trim();
					}
					if ((password == null) || (password.isEmpty())) {
						getLogger().error("File '" + fileName + "' does not contain any lines.");
						return CommandResult.CLI_FAILURE;
					}
				} catch (IOException e) {
					getLogger().error("File '" + fileName + "' can not be read: " + e.getMessage());
					return CommandResult.CLI_FAILURE;
				}
			}
		} else if (parameters.containsKey(USERPASS_PROMTP_ARGS)) {
			password = parameters.get(USERPASS_PROMTP_ARGS);
			parameters.remove(USERPASS_PROMTP_ARGS);
		} else {
			getLogger().error("Password should have been specified as an argument (" + USERPASS_ARGS + ") or as a prompt flag ("+ USERPASS_PROMTP_ARGS + ")");
			return CommandResult.CLI_FAILURE;
		}
		
		if (parameters.containsKey(DESTINATION_ARG)) {
			final String destinationDirName = parameters.get(DESTINATION_ARG);
			this.destination = new File(destinationDirName);
			if (!destination.isDirectory() || !destination.canWrite()) {
				getLogger()
						.error("Directory " + destinationDirName + " was not a directory, or could not be written to.");
				return CommandResult.CLI_FAILURE;
			}
		} else {
			destination = new File(System.getProperty("user.dir"));
		}

		final X500Name userDn;
		try {
			userDn = new X500Name(subjectDn);
		} catch (IllegalArgumentException e) {
			getLogger().error(SDN_ARG + " '" + subjectDn + "' is not a valid DN: " + e.getMessage());
			return CommandResult.CLI_FAILURE;
		}
		final JsonObject param = new JsonObject();
		try {
			PKCS10CertificationRequest pkcs10 = getCsr(userDn, subjectAltName);

			final StringWriter pemout = new StringWriter();
			JcaPEMWriter pm = new JcaPEMWriter(pemout);
			pm.writeObject(pkcs10);
			pm.close();
			param.addProperty("certificate_request", pemout.toString());
		} catch (IOException e) {
			// For example a key file that can not be read
			getLogger().error("Could not create the certificate request: " + e.getMessage());
			return CommandResult.CLI_FAILURE;
		}
		param.addProperty("certificate_profile_name", certificateProfileName);
		param.addProperty("end_entity_profile_name", endEntityProfileName);
		param.addProperty("certificate_authority_name", caName);
		param.addProperty("username", username);
		param.addProperty("password", password);
		param.addProperty("include_chain", "false");

		// connect to EJBCA and send the CSR and get an issued certificate back
		final RestResponse response;
		try {
			response = post(COMMAND_PATH, param);
		} catch (RestCallException e) {
			getLogger().error(e.getMessage());
			return CommandResult.FUNCTIONAL_FAILURE;
		}
		if (isWaitingForApproval(response)) {
			approvalPending = true;
			return reportWaitingForApproval(response, requestId -> "When it has been approved, run 'certificate finalize "
					+ "--requestid " + requestId + "' to get the certificate.");
		}
		if (!response.isSuccess()) {
			return reportFailure(response);
		}
		try {
			final String base64cert = JsonUtil.getString(response.getBodyAsJsonObject(), "certificate");
			if (base64cert == null) {
				getLogger().error("The response from EJBCA does not contain a certificate.");
				return CommandResult.FUNCTIONAL_FAILURE;
			}
			certificate = CertTools.getCertfromByteArray(Base64.decode(base64cert.getBytes()), X509Certificate.class);
		} catch (JsonParseException | IllegalStateException | UnsupportedOperationException
				| CertificateParsingException e) {
			getLogger().error("Could not read the response from EJBCA: " + e.getMessage());
			return CommandResult.FUNCTIONAL_FAILURE;
		}
		getLogger().info("End entity with username " + username + " has succesfully been enrolled.");
		File certificateFile = new File(destination, username + ".pem");
		// Write the resulting cert to file
		try (FileOutputStream fos = new FileOutputStream(certificateFile)) {
			fos.write(CertTools.getPemFromCertificate(certificate).getBytes());
		} catch (IOException | CertificateEncodingException e) {
			getLogger().error("Could not write to certificate file " + certificateFile + ". " + e.getMessage());
			return CommandResult.FUNCTIONAL_FAILURE;
		}
		getLogger().info("PEM certificate written to file '" + certificateFile + "'");
		return CommandResult.SUCCESS;
	}

	@Override
	public String[] getCommandPath() {
		return new String[] { MAINCOMMAND };
	}

	protected abstract PKCS10CertificationRequest getCsr(final X500Name userdn, final String subjectAltName)
			throws IOException;

	protected File getDestination() {
		return destination;
	}

	/** @return the issued certificate, or null if none was issued */
	protected X509Certificate getCertificate() {
		return certificate;
	}

	/**
	 * @return true if EJBCA answered that the enrollment needs approval. The certificate request is then kept by
	 *         EJBCA, and the certificate is issued for it by 'certificate finalize'.
	 */
	protected boolean isApprovalPending() {
		return approvalPending;
	}

	protected String getUsername() {
		return username;
	}
	protected String getPassword() {
		return password;
	}
	
	protected static PKCS10CertificationRequest generateCertificateRequest(final X500Name userDN,
			final String subjectAltName, final PublicKey publicKey, final PrivateKey privateKey) throws IOException {
		// Add an altName extension
		ExtensionsGenerator extensionsGenerator = new ExtensionsGenerator();
		if (!StringUtils.isBlank(subjectAltName)) {
			GeneralNames san = DnComponents.getGeneralNamesFromAltName(subjectAltName);
			extensionsGenerator.addExtension(Extension.subjectAlternativeName, false, san);
		}
		DERSet attributes;
		if (!extensionsGenerator.isEmpty()) {
			final Extensions extensions = extensionsGenerator.generate();
			// Add the extension(s) to the PKCS#10 request as a pkcs_9_at_extensionRequest
			ASN1EncodableVector extensionattr = new ASN1EncodableVector();
			extensionattr.add(PKCSObjectIdentifiers.pkcs_9_at_extensionRequest);
			extensionattr.add(new DERSet(extensions));
			// Complete the Attribute section of the request, the set (Attributes) contains one sequence (Attribute)
			ASN1EncodableVector v = new ASN1EncodableVector();
			v.add(new DERSequence(extensionattr));
			attributes = new DERSet(v);
		} else {
			attributes = new DERSet();
		}
		
		List<String> sigAlgs = AlgorithmTools.getSignatureAlgorithms(publicKey);
		if (sigAlgs.isEmpty()) {
			log.error("Unable to generate CSR, no signature algorithms available for public key of type: " + publicKey.getClass().getName());
			return null;
		}
		final String sigAlg;
		if ( publicKey instanceof RSAPublicKey ) {
			sigAlg = "SHA256WithRSA"; // Avoid SHA1WithRSA that AlgorithmTools.getSignatureAlgorithms will return
		} else {
			sigAlg = sigAlgs.get(0);
		}
		try {
			return CertTools.genPKCS10CertificationRequest(sigAlg, userDN, publicKey, attributes, privateKey, BouncyCastleProvider.PROVIDER_NAME);
		} catch (OperatorCreationException e) {
			log.error("Unable to generate CSR: " + e.getLocalizedMessage());
			return null;
		}

	}

}
