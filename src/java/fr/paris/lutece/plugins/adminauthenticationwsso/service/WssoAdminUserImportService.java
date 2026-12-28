/*
 * Copyright (c) 2002-2025, Mairie de Paris
 * All rights reserved.
 *
 * Redistribution and use in source and binary forms, with or without
 * modification, are permitted provided that the following conditions
 * are met:
 *
 *  1. Redistributions of source code must retain the above copyright notice
 *     and the following disclaimer.
 *
 *  2. Redistributions in binary form must reproduce the above copyright notice
 *     and the following disclaimer in the documentation and/or other materials
 *     provided with the distribution.
 *
 *  3. Neither the name of 'Mairie de Paris' nor 'Lutece' nor the names of its
 *     contributors may be used to endorse or promote products derived from
 *     this software without specific prior written permission.
 *
 * THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS "AS IS"
 * AND ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE
 * IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE
 * ARE DISCLAIMED. IN NO EVENT SHALL THE COPYRIGHT HOLDERS OR CONTRIBUTORS BE
 * LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR
 * CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF
 * SUBSTITUTE GOODS OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS
 * INTERRUPTION) HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN
 * CONTRACT, STRICT LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE)
 * ARISING IN ANY WAY OUT OF THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE
 * POSSIBILITY OF SUCH DAMAGE.
 *
 * License 1.0
 */
package fr.paris.lutece.plugins.adminauthenticationwsso.service;

import fr.paris.lutece.plugins.adminauthenticationwsso.AdminWssoUser;
import fr.paris.lutece.plugins.adminauthenticationwsso.util.WssoLdapUtil;
import fr.paris.lutece.plugins.priority.annotation.LutecePriority;
import fr.paris.lutece.portal.business.user.AdminUser;
import fr.paris.lutece.portal.business.user.AdminUserHome;
import fr.paris.lutece.portal.business.user.attribute.AdminUserField;
import fr.paris.lutece.portal.business.user.attribute.AdminUserFieldHome;
import fr.paris.lutece.portal.business.user.attribute.IAttribute;
import fr.paris.lutece.portal.business.user.attribute.ISimpleValuesAttributes;
import fr.paris.lutece.portal.business.user.authentication.LuteceDefaultAdminUser;
import fr.paris.lutece.portal.business.workgroup.AdminWorkgroupHome;
import fr.paris.lutece.portal.service.admin.AdminUserService;
import fr.paris.lutece.portal.service.admin.ImportAdminUserService;
import fr.paris.lutece.portal.service.csv.CSVMessageDescriptor;
import fr.paris.lutece.portal.service.csv.CSVMessageLevel;
import fr.paris.lutece.portal.service.i18n.I18nService;
import fr.paris.lutece.portal.service.plugin.Plugin;
import fr.paris.lutece.portal.service.plugin.PluginService;
import fr.paris.lutece.portal.service.user.attribute.AdminUserFieldListenerService;
import fr.paris.lutece.portal.service.user.attribute.AttributeService;
import jakarta.enterprise.context.ApplicationScoped;
import jakarta.enterprise.inject.Alternative;
import jakarta.enterprise.inject.spi.CDI;
import jakarta.inject.Inject;
import jakarta.inject.Named;

import java.sql.Timestamp;
import java.text.DateFormat;
import java.text.ParseException;
import java.text.SimpleDateFormat;
import java.util.ArrayList;
import java.util.Date;
import java.util.HashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.stream.Collectors;

import javax.naming.directory.DirContext;
import org.apache.commons.lang3.StringUtils;
import org.apache.logging.log4j.LogManager;
import org.apache.logging.log4j.Logger;

@ApplicationScoped
@Named( "adminUserImportService" )
@Alternative
@LutecePriority( "adminUserImportService.WssoAdminUserImportService" )
public class WssoAdminUserImportService extends ImportAdminUserService
{
    private static final Logger LOGGER = LogManager.getLogger( );
    
    //Constants
    private static final String CONSTANT_RIGHT = "right";
    private static final String CONSTANT_ROLE = "role";
    private static final String CONSTANT_WORKGROUP = "workgroup";
    // The 12 fixed columns of the core export are read (indexes 0 to 11), then the roles, rights, workgroups and attributes
    private static final int CONSTANT_MINIMUM_COLUMNS_PER_LINE = 12;
    // Column of the e-mail: access code, last name, first name, e-mail
    private static final int CONSTANT_INDEX_EMAIL = 3;
    
    //Template
    private static final String TEMPLATE_WSSO_IMPORT_USERS_FROM_FILE = "admin/plugins/adminauthenticationwsso/import_wsso_users_from_file.html";
    
    //Messages
    private static final String MESSAGE_ERROR_IMPORTING_ATTRIBUTES = "portal.users.import_users_from_file.errorImportingAttributes";
    private static final String MESSAGE_NO_LEVEL = "adminauthenticationwsso.import_users_from_file.importNoLevel";
    private static final String MESSAGE_NO_STATUS = "adminauthenticationwsso.import_users_from_file.importNoStatus";
    private static final String MESSAGE_ERROR_USER_EMAIL_NOT_FOUND = "adminauthenticationwsso.import_users_from_file.emailNotFound";
    private static final String MESSAGE_ERROR_SEVERAL_SAME_EMAIL = "adminauthenticationwsso.import_users_from_file.manyUsersWithThisEmail";
    
    
    private static DirContext _context;
    
    @Inject
    private AttributeService _attributeService;
    
    /**
     * {@inheritDoc}
     */
    @Override
    protected List<CSVMessageDescriptor> readLineOfCSVFile( String [ ] strLineDataArray, int nLineNumber, Locale locale, String strBaseUrl )
    {
        if ( nLineNumber == 1)
        {
            //Open a connection the the LDAP; used for all the import process.
            _context = WssoLdapUtil.getNewContext( );
        }
        
        List<CSVMessageDescriptor> listMessages = new ArrayList<CSVMessageDescriptor>( );
        
        //We skip the access code (because get from the LDAP, from the email)
        int nIndex = 1;
        
        String strLastName = strLineDataArray [nIndex++];
        String strFirstName = strLineDataArray [nIndex++];
        String strEmail = strLineDataArray [nIndex++];

        // An existing admin is updated only when « update existing users » is checked; otherwise the core line check has refused the line
        int nEmailUserId = AdminUserHome.checkEmailAlreadyInUse( strEmail );
        boolean bUpdateUser = getUpdateExistingUsers( ) && nEmailUserId > 0;
        String strStatus = strLineDataArray [nIndex++];
        int nStatus = 0;

        if ( StringUtils.isNotEmpty( strStatus ) && StringUtils.isNumeric( strStatus ) )
        {
            nStatus = Integer.parseInt( strStatus );
        }
        else
        {
            Object [ ] args = {
                    strEmail, nStatus
            };
            String strMessage = I18nService.getLocalizedString( MESSAGE_NO_STATUS, args, locale );
            CSVMessageDescriptor message = new CSVMessageDescriptor( CSVMessageLevel.INFO, nLineNumber, strMessage );
            listMessages.add( message );
        }

        String strLocale = strLineDataArray [nIndex++];
        String strLevelUser = strLineDataArray [nIndex++];
        int nLevelUser = 3;

        if ( StringUtils.isNotEmpty( strLevelUser ) && StringUtils.isNumeric( strLevelUser ) )
        {
            nLevelUser = Integer.parseInt( strLevelUser );
        }
        else
        {
            Object [ ] args = {
                    strEmail, nLevelUser
            };
            String strMessage = I18nService.getLocalizedString( MESSAGE_NO_LEVEL, args, locale );
            CSVMessageDescriptor message = new CSVMessageDescriptor( CSVMessageLevel.INFO, nLineNumber, strMessage );
            listMessages.add( message );
        }

        // We ignore the reset password attribute because we set it to true anyway.
        // String strResetPassword = strLineDataArray[nIndex++];
        nIndex++;

        boolean bResetPassword = true;
        String strAccessibilityMode = strLineDataArray [nIndex++];
        boolean bAccessibilityMode = Boolean.parseBoolean( strAccessibilityMode );
        // We ignore the password max valid date attribute because we changed the password.
        // String strPasswordMaxValidDate = strLineDataArray[nIndex++];
        nIndex++;

        Timestamp passwordMaxValidDate = null;
        // We ignore the account max valid date attribute
        // String strAccountMaxValidDate = strLineDataArray[nIndex++];
        nIndex++;

        Timestamp accountMaxValidDate = AdminUserService.getAccountMaxValidDate( );
        String strDateLastLogin = strLineDataArray [nIndex++];
        Timestamp dateLastLogin = new Timestamp( AdminUser.getDefaultDateLastLogin( ).getTime( ) );

        if ( StringUtils.isNotBlank( strDateLastLogin ) )
        {
            DateFormat dateFormat = new SimpleDateFormat( );
            Date dateParsed;

            try
            {
                dateParsed = dateFormat.parse( strDateLastLogin );
            }
            catch( ParseException e )
            {
                LOGGER.debug( "Import of WSSO users, line {}: the date of the last login is not valid, it is ignored", nLineNumber );
                dateParsed = null;
            }

            if ( dateParsed != null )
            {
                dateLastLogin = new Timestamp( dateParsed.getTime( ) );
            }
        }

        AdminUser user = null;

        if ( bUpdateUser )
        {
            user = AdminUserHome.findUserByLogin( AdminUserHome.findUserByEmail( strEmail ) );
        }
        else
        {
            user = new LuteceDefaultAdminUser( );
        }
        
        List<AdminWssoUser> userList = WssoLdapUtil.getWssoUserListFromEmail( _context, strEmail );
        
        if ( userList.isEmpty( ) )
        {
            Object [ ] args = {
                   strEmail
            };
            String strErrorMessage = I18nService.getLocalizedString( MESSAGE_ERROR_USER_EMAIL_NOT_FOUND, args, locale );
            listMessages.add( new CSVMessageDescriptor(CSVMessageLevel.ERROR, nLineNumber , strErrorMessage ) );
            LOGGER.info( "Import of WSSO users, line {}: the email is not in the LDAP directory", nLineNumber );
        }
        else if ( userList.size( ) > 1 )
        {
            Object [ ] args = {
                   strEmail
            };
            String strErrorMessage = I18nService.getLocalizedString( MESSAGE_ERROR_SEVERAL_SAME_EMAIL, args, locale );
            listMessages.add( new CSVMessageDescriptor(CSVMessageLevel.ERROR, nLineNumber , strErrorMessage ) );
            LOGGER.info( "Import of WSSO users, line {}: the email is several times in the LDAP directory", nLineNumber );
        }
        else
        {
            AdminWssoUser adminWssoUser = (AdminWssoUser)userList.toArray( )[0];
            user.setAccessCode( adminWssoUser.getAccessCode( ) );
            user.setLastName( strLastName );
            user.setFirstName( strFirstName );
            user.setEmail( strEmail );
            user.setStatus( nStatus );
            user.setUserLevel( nLevelUser );
            user.setLocale( new Locale( strLocale ) );
            user.setAccessibilityMode( bAccessibilityMode );
            
            if ( bUpdateUser )
            {
                // We update the user
                AdminUserHome.update( user );
            }
            else
            {
                // We create the user
                user.setPasswordReset( bResetPassword );
                user.setPasswordMaxValidDate( passwordMaxValidDate );
                user.setAccountMaxValidDate( accountMaxValidDate );
                user.setDateLastLogin( dateLastLogin );
                AdminUserHome.create( user );
            }

            // We remove any previous right, roles, workgroup and attributes of the user
            AdminUserHome.removeAllRightsForUser( user.getUserId( ) );
            AdminUserHome.removeAllRolesForUser( user.getUserId( ) );

            // We remove the user fields from id user
            AdminUserFieldHome.removeUserFieldsFromIdUser( user.getUserId( ) );
            
            // We notify the remove user field listener (such as field profile)
            removeFields( user, locale );

            // We get every attribute, role, right and workgroup of the user
            Map<Integer, List<String>> mapAttributesValues = new HashMap<Integer, List<String>>( );
            List<String> listAdminRights = new ArrayList<String>( );
            List<String> listAdminRoles = new ArrayList<String>( );
            List<String> listAdminWorkgroups = new ArrayList<String>( );

            while ( nIndex < strLineDataArray.length )
            {
                String strValue = strLineDataArray [nIndex];
                readAttribute( strValue, listAdminRights, listAdminRoles, listAdminWorkgroups, mapAttributesValues );
                nIndex++;
            }

            // We create rights
            for ( String strRight : listAdminRights )
            {
                AdminUserHome.createRightForUser( user.getUserId( ), strRight );
            }

            // We create roles
            for ( String strRole : listAdminRoles )
            {
                AdminUserHome.createRoleForUser( user.getUserId( ), strRole );
            }

            // We create workgroups
            for ( String strWorkgoup : listAdminWorkgroups )
            {
                AdminWorkgroupHome.addUserForWorkgroup( user, strWorkgoup );
            }

            List<IAttribute> listAttributes = _attributeService.getAllAttributesWithoutFields( locale );

            // We save the attributes found
            saveAttributes( listAttributes, user, nLineNumber, mapAttributesValues, listMessages, locale );
        }

        return listMessages;
    }

    private void removeFields( AdminUser user, Locale locale )
    {
        CDI.current( ).select( AdminUserFieldListenerService.class )
                .forEach( adminUserFieldListenerService -> adminUserFieldListenerService.doRemoveUserFields( user, locale ) );
    }

    private void readAttribute( String strValue, List<String> listAdminRights, List<String> listAdminRoles, List<String> listAdminWorkgroups,
            Map<Integer, List<String>> mapAttributesValues )
    {
        if ( StringUtils.isNotBlank( strValue ) && ( strValue.indexOf( getAttributesSeparator( ) ) > 0 ) )
        {
            int nSeparatorIndex = strValue.indexOf( getAttributesSeparator( ) );
            String strLineId = strValue.substring( 0, nSeparatorIndex );

            if ( StringUtils.isNotBlank( strLineId ) )
            {
                if ( StringUtils.equalsIgnoreCase( strLineId, CONSTANT_RIGHT ) )
                {
                    listAdminRights.add( strValue.substring( nSeparatorIndex + 1 ) );
                }
                else
                    if ( StringUtils.equalsIgnoreCase( strLineId, CONSTANT_ROLE ) )
                    {
                        listAdminRoles.add( strValue.substring( nSeparatorIndex + 1 ) );
                    }
                    else
                        if ( StringUtils.equalsIgnoreCase( strLineId, CONSTANT_WORKGROUP ) )
                        {
                            listAdminWorkgroups.add( strValue.substring( nSeparatorIndex + 1 ) );
                        }
                        else
                        {
                            int nAttributeId = Integer.parseInt( strLineId );

                            String strAttributeValue = strValue.substring( nSeparatorIndex + 1 );
                            List<String> listValues = mapAttributesValues.get( nAttributeId );

                            if ( listValues == null )
                            {
                                listValues = new ArrayList<String>( );
                            }

                            listValues.add( strAttributeValue );
                            mapAttributesValues.put( nAttributeId, listValues );
                        }
            }
        }
    }

    private void saveAttributes( List<IAttribute> listAttributes, AdminUser user, int nLineNumber, Map<Integer, List<String>> mapAttributesValues,
            List<CSVMessageDescriptor> listMessages, Locale locale )
    {
        List<IAttribute> listSimpleValuesAttributes = listAttributes.stream( ).filter( a -> a instanceof ISimpleValuesAttributes ).collect( Collectors.toList( ) );
        for ( IAttribute attribute : listSimpleValuesAttributes )
        {
            List<String> listValues = mapAttributesValues.get( attribute.getIdAttribute( ) );

            if (null == listValues || listValues.isEmpty( ))
            {
                continue;
            }
            
            int nIdField = 0;
            for ( String strValue : listValues )
            {
                int nSeparatorIndex = strValue.indexOf( getAttributesSeparator( ) );

                if ( nSeparatorIndex >= 0 )
                {
                    nIdField = 0;

                    try
                    {
                        nIdField = Integer.parseInt( strValue.substring( 0, nSeparatorIndex ) );
                    }
                    catch( NumberFormatException e )
                    {
                        nIdField = 0;
                    }

                    strValue = strValue.substring( nSeparatorIndex + 1 );
                }
                else
                {
                    nIdField = 0;
                }

                createFields( attribute, user, strValue, nIdField, nLineNumber, listMessages, locale );
            }
        }
    }

    private void createFields( IAttribute attribute, AdminUser user, String strValue, int nIdField, int nLineNumber, List<CSVMessageDescriptor> listMessages,
            Locale locale )
    {
        Plugin pluginCore = PluginService.getCore( );
        boolean bCoreAttribute = ( attribute.getPlugin( ) == null ) || StringUtils.equals( pluginCore.getName( ), attribute.getPlugin( ).getName( ) );
        try
        {
            List<AdminUserField> listUserFields = ( (ISimpleValuesAttributes) attribute ).getUserFieldsData( new String [ ] {
                    strValue
            }, user );

            for ( AdminUserField userField : listUserFields )
            {
                if ( userField != null )
                {
                    userField.getAttributeField( ).setIdField( nIdField );
                    AdminUserFieldHome.create( userField );
                }
            }

            if ( !bCoreAttribute )
            {
                CDI.current().select(AdminUserFieldListenerService.class )
                .forEach( adminUserFieldListenerService ->              
                    adminUserFieldListenerService.doCreateUserFields( user, listUserFields, locale ));
            }
        }
        catch( Exception e )
        {
            LOGGER.error( "Import of WSSO users, line {}: the attributes were not imported", nLineNumber, e );

            String strErrorMessage = I18nService.getLocalizedString( MESSAGE_ERROR_IMPORTING_ATTRIBUTES, locale );
            CSVMessageDescriptor error = new CSVMessageDescriptor( CSVMessageLevel.ERROR, nLineNumber, strErrorMessage );
            listMessages.add( error );
        }
    }

    /**
     * {@inheritDoc}
     */
    @Override
    public String getImportFromFileTemplate( )
    {
        return TEMPLATE_WSSO_IMPORT_USERS_FROM_FILE;
    }

    /**
     * {@inheritDoc}
     */
    @Override
    public int getNbMinColumns( )
    {
        return CONSTANT_MINIMUM_COLUMNS_PER_LINE;
    }
    
    /**
     * {@inheritDoc}
     */
    @Override
    public String getAccessCode( String [ ] strLineDataArray )
    {
        // The access code of the file is ignored (it comes from the LDAP): the admin is identified by the e-mail
        return AdminUserHome.findUserByEmail( getEmail( strLineDataArray ) );
    }
    
    /**
     * {@inheritDoc}
     */
    @Override
    public String getEmail( String [ ] strLineDataArray )
    {
        return strLineDataArray [CONSTANT_INDEX_EMAIL];
    }
}
