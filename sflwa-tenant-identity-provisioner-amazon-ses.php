<?php
/**
 * Plugin Name:       SFLWA Identity & Tenant Provisioner for Amazon SES
 * Description:       Automated multi-tenant onboarding for Amazon SES with isolated tenant identity bindings, IAM access generation, DKIM DNS output, and native tenant status reporting.
 * Version:           1.3.3
 * Author:            South Florida Web Advisors
 * Author URI:        https://southfloridawebadvisors.com/
 * Text Domain:       sflwa-tenant-identity-provisioner-amazon-ses
 * License:           GPLv2 or later
 * License URI:       https://www.gnu.org/licenses/gpl-2.0.html
 */

if (!defined('ABSPATH')) {
    exit; // Exit if accessed directly
}

// Load Composer autoloader within an isolated scope to avoid global variable leakage
(function() {
    $autoloader_path = plugin_dir_path(__FILE__) . 'vendor/autoload.php';
    if (file_exists($autoloader_path)) {
        require_once $autoloader_path;
    }
})();

use Aws\SesV2\SesV2Client;
use Aws\Iam\IamClient;
use Aws\Sts\StsClient;
use Aws\Exception\AwsException;

class SFLWA_SES_Tenant_Provisioner {

    private $option_key = 'sflwa_stp_accounts';
    private $old_option_key = 'ses_tenant_provisioner_accounts';
    private $fixed_region = 'us-east-1';
    private $fixed_iam_group = 'AWSSESSendingGroupDoNotRename';

    public function __construct() {
        add_action('admin_init', [$this, 'sflwa_stp_check_migration']);
        add_action('admin_menu', [$this, 'sflwa_stp_add_menu']);
        add_action('admin_init', [$this, 'sflwa_stp_handle_actions']);
        add_action('admin_enqueue_scripts', [$this, 'sflwa_stp_enqueue_assets']);
    }

    /**
     * Migration Check: Move old option values seamlessly
     */
    public function sflwa_stp_check_migration() {
        $old_data = get_option($this->old_option_key);
        if (!empty($old_data)) {
            $new_data = get_option($this->option_key, []);
            if (empty($new_data)) {
                update_option($this->option_key, $old_data);
            }
            delete_option($this->old_option_key);
        }
    }

    /**
     * Enqueue JS for Clipboard Copying
     */
    public function sflwa_stp_enqueue_assets($hook) {
        if (empty($hook) || strpos($hook, 'sflwa-tenant-identity-provisioner-amazon-ses') === false) {
            return;
        }

        wp_register_script('sflwa-stp-script', false, [], '1.3.3', true);
        wp_enqueue_script('sflwa-stp-script');
        
        $custom_js = "
        function sflwaStpCopyText(elementId, button) {
            var el = document.getElementById(elementId);
            var text = el.innerText || el.textContent;
            navigator.clipboard.writeText(text).then(function() {
                var oldText = button.innerText;
                button.innerText = 'Copied!';
                button.style.background = '#27ae60';
                button.style.color = '#fff';
                setTimeout(function() {
                    button.innerText = oldText;
                    button.style.background = '';
                    button.style.color = '';
                }, 2000);
            });
        }";
        wp_add_inline_script('sflwa-stp-script', $custom_js);
    }

    /**
     * Create Dashboard Admin Menus
     */
    public function sflwa_stp_add_menu() {
        add_menu_page('SES Tenants', 'SES Tenants', 'manage_options', 'sflwa-tenant-identity-provisioner-amazon-ses', [$this, 'sflwa_stp_render_main_page'], 'dashicons-email-alt', 80);
        add_submenu_page('sflwa-tenant-identity-provisioner-amazon-ses', 'Provision Tenant', 'Provision Tenant', 'manage_options', 'sflwa-tenant-identity-provisioner-amazon-ses', [$this, 'sflwa_stp_render_main_page']);
        add_submenu_page('sflwa-tenant-identity-provisioner-amazon-ses', 'Tenant Statistics', 'Tenant Statistics', 'manage_options', 'sflwa-tenant-identity-provisioner-amazon-ses-stats', [$this, 'sflwa_stp_render_stats_page']);
        add_submenu_page('sflwa-tenant-identity-provisioner-amazon-ses', 'AWS Accounts Settings', 'AWS Settings', 'manage_options', 'sflwa-tenant-identity-provisioner-amazon-ses-settings', [$this, 'sflwa_stp_render_settings_page']);
    }

    /**
     * Handle Form Actions
     */
    public function sflwa_stp_handle_actions() {
        if (!current_user_can('manage_options')) {
            return;
        }

        if (isset($_POST['sflwa_stp_action']) && $_POST['sflwa_stp_action'] === 'add_account') {
            check_admin_referer('sflwa_stp_add_account_nonce');

            $label      = isset($_POST['account_label']) ? sanitize_text_field(wp_unslash($_POST['account_label'])) : '';
            $access_key = isset($_POST['access_key_id']) ? sanitize_text_field(wp_unslash($_POST['access_key_id'])) : '';
            $secret_key = isset($_POST['secret_access_key']) ? sanitize_text_field(wp_unslash($_POST['secret_access_key'])) : '';
            $config_set = isset($_POST['config_set_name']) ? sanitize_text_field(wp_unslash($_POST['config_set_name'])) : '';

            $accounts = get_option($this->option_key, []);
            $account_id = uniqid('acc_');

            $accounts[$account_id] = [
                'id'         => $account_id,
                'label'      => $label,
                'access_key' => $access_key,
                'secret_key' => $secret_key,
                'config_set' => $config_set,
            ];

            update_option($this->option_key, $accounts);
            wp_safe_redirect(admin_url('admin.php?page=sflwa-tenant-identity-provisioner-amazon-ses-settings&message=account_added'));
            exit;
        }

        if (isset($_GET['sflwa_stp_action']) && $_GET['sflwa_stp_action'] === 'delete_account') {
            check_admin_referer('sflwa_stp_delete_account_nonce');

            $account_id = isset($_GET['account_id']) ? sanitize_text_field(wp_unslash($_GET['account_id'])) : '';
            $accounts   = get_option($this->option_key, []);

            if (isset($accounts[$account_id])) {
                unset($accounts[$account_id]);
                update_option($this->option_key, $accounts);
            }

            wp_safe_redirect(admin_url('admin.php?page=sflwa-tenant-identity-provisioner-amazon-ses-settings&message=account_deleted'));
            exit;
        }
    }

    /**
     * Render AWS Settings Page
     */
    public function sflwa_stp_render_settings_page() {
        $accounts = get_option($this->option_key, []);
        // phpcs:ignore WordPress.Security.NonceVerification.Recommended -- Read-only URL message parameter for UI feedback; no state modification.
        $message  = isset($_GET['message']) ? sanitize_text_field(wp_unslash($_GET['message'])) : '';
        ?>
        <div class="wrap">
            <h1>AWS Accounts & Operator Settings</h1>
            <p>Configure your parent AWS Account Operator credentials here. These credentials execute background provisions.</p>

            <?php if ($message === 'account_added'): ?>
                <div class="notice notice-success is-dismissible"><p>AWS Account added successfully!</p></div>
            <?php elseif ($message === 'account_deleted'): ?>
                <div class="notice notice-success is-dismissible"><p>AWS Account deleted.</p></div>
            <?php endif; ?>

            <div class="card" style="max-width: 800px; margin-top: 20px; padding: 20px;">
                <h2>Add Saved AWS Account</h2>
                <form method="POST" action="">
                    <?php wp_nonce_field('sflwa_stp_add_account_nonce'); ?>
                    <input type="hidden" name="sflwa_stp_action" value="add_account">
                    <table class="form-table">
                        <tr><th scope="row"><label for="account_label">Account Label</label></th><td><input type="text" name="account_label" id="account_label" class="regular-text" required></td></tr>
                        <tr><th scope="row"><label for="access_key_id">Operator Access Key ID</label></th><td><input type="text" name="access_key_id" id="access_key_id" class="regular-text" required></td></tr>
                        <tr><th scope="row"><label for="secret_access_key">Operator Secret Access Key</label></th><td><input type="password" name="secret_access_key" id="secret_access_key" class="regular-text" required></td></tr>
                        <tr><th scope="row"><label for="config_set_name">Default Configuration Set</label></th><td><input type="text" name="config_set_name" id="config_set_name" class="regular-text" required></td></tr>
                    </table>
                    <?php submit_button('Save AWS Account'); ?>
                </form>
            </div>

            <h2 style="margin-top: 30px;">Saved AWS Accounts</h2>
            <table class="wp-list-table widefat fixed striped" style="max-width: 800px;">
                <thead><tr><th>Account Label</th><th>Access Key ID</th><th>Config Set</th><th>Actions</th></tr></thead>
                <tbody>
                    <?php if (empty($accounts)): ?>
                        <tr><td colspan="4">No AWS Accounts configured yet.</td></tr>
                    <?php else: ?>
                        <?php foreach ($accounts as $acc): ?>
                            <tr>
                                <td><strong><?php echo esc_html($acc['label']); ?></strong></td>
                                <td><code><?php echo esc_html(substr($acc['access_key'], 0, 8) . '...'); ?></code></td>
                                <td><code><?php echo esc_html($acc['config_set']); ?></code></td>
                                <td>
                                    <?php 
                                    $del_url = wp_nonce_url(
                                        admin_url('admin.php?page=sflwa-tenant-identity-provisioner-amazon-ses-settings&sflwa_stp_action=delete_account&account_id=' . $acc['id']),
                                        'sflwa_stp_delete_account_nonce'
                                    );
                                    ?>
                                    <a href="<?php echo esc_url($del_url); ?>" class="button button-link-delete" onclick="return confirm('Delete entry?');">Delete</a>
                                </td>
                            </tr>
                        <?php endforeach; ?>
                    <?php endif; ?>
                </tbody>
            </table>
        </div>
        <?php
    }

    /**
     * Render Provision Tenant Page
     */
    public function sflwa_stp_render_main_page() {
        $accounts      = get_option($this->option_key, []);
        $results       = null;
        $error_message = '';

        $request_method = isset($_SERVER['REQUEST_METHOD']) ? sanitize_text_field(wp_unslash($_SERVER['REQUEST_METHOD'])) : '';

        if ($request_method === 'POST' && isset($_POST['sflwa_stp_do_provision'])) {
            if (!isset($_POST['_wpnonce']) || !wp_verify_nonce(sanitize_key($_POST['_wpnonce']), 'sflwa_stp_provision_nonce')) {
                wp_die(esc_html__('Nonce verification failed.', 'sflwa-tenant-identity-provisioner-amazon-ses'));
            }

            $selected_account_id = isset($_POST['selected_account']) ? sanitize_text_field(wp_unslash($_POST['selected_account'])) : '';
            $domain_input        = isset($_POST['domain_name']) ? trim(sanitize_text_field(wp_unslash($_POST['domain_name']))) : '';

            if (empty($domain_input) || !isset($accounts[$selected_account_id])) {
                $error_message = "Please select a valid AWS Account and enter a domain.";
            } else {
                $acc = $accounts[$selected_account_id];
                $results = $this->sflwa_stp_execute_aws_provision($acc, $domain_input);
                if (is_wp_error($results)) {
                    $error_message = $results->get_error_message();
                    $results = null;
                }
            }
        }
        ?>
        <div class="wrap">
            <h1>SES Tenant Provisioner</h1>
            <?php if (empty($accounts)): ?>
                <div class="notice notice-warning"><p>No AWS Accounts found. Please configure an AWS Account first.</p></div>
            <?php else: ?>
                <?php if (!empty($error_message)): ?>
                    <div class="notice notice-error"><p><strong>AWS Error:</strong> <?php echo esc_html($error_message); ?></p></div>
                <?php endif; ?>
                <div class="card" style="max-width: 800px; padding: 20px;">
                    <form method="POST" action="">
                        <?php wp_nonce_field('sflwa_stp_provision_nonce'); ?>
                        <input type="hidden" name="sflwa_stp_do_provision" value="1">
                        <table class="form-table">
                            <tr>
                                <th scope="row"><label for="selected_account">Target AWS Account</label></th>
                                <td>
                                    <select name="selected_account" id="selected_account" style="width: 100%; max-width: 400px;">
                                        <?php 
                                        uasort($accounts, function($a, $b) {
                                            return strcasecmp($a['label'], $b['label']);
                                        });
                                        foreach ($accounts as $acc): 
                                        ?>
                                            <option value="<?php echo esc_attr($acc['id']); ?>"><?php echo esc_html($acc['label'] . ' (' . $acc['config_set'] . ')'); ?></option>
                                        <?php endforeach; ?>
                                    </select>
                                </td>
                            </tr>
                            <tr>
                                <th scope="row"><label for="domain_name">Target Domain Name</label></th>
                                <td><input type="text" name="domain_name" id="domain_name" class="regular-text" placeholder="e.g. hoodcanaltravel.com" required></td>
                            </tr>
                        </table>
                        <?php submit_button('Provision Tenant & Generate Credentials', 'primary', 'submit', true); ?>
                    </form>
                </div>

                <?php if ($results): ?>
                    <div class="card" style="max-width: 900px; margin-top: 25px; padding: 20px;">
                        <h2>1. Generated Tenant Credentials & Server Info</h2>
                        <table class="widefat striped">
                            <tr><th style="width: 220px;">Tenant Name</th><td><code><?php echo esc_html($results['tenant_name']); ?></code></td></tr>
                            <tr><th>IAM User</th><td><code><?php echo esc_html($results['iam_user']); ?></code></td></tr>
                            <tr>
                                <th>Access Key ID</th>
                                <td>
                                    <strong id="cred_access_key"><?php echo esc_html($results['access_key_id']); ?></strong>
                                    <button type="button" class="button button-small" onclick="sflwaStpCopyText('cred_access_key', this)" style="margin-left: 10px;">Copy Key ID</button>
                                </td>
                            </tr>
                            <tr>
                                <th>Secret Access Key</th>
                                <td>
                                    <strong id="cred_secret_key"><?php echo esc_html($results['secret_key']); ?></strong>
                                    <button type="button" class="button button-small" onclick="sflwaStpCopyText('cred_secret_key', this)" style="margin-left: 10px;">Copy Secret</button>
                                </td>
                            </tr>
                            <tr><th>Configuration Set</th><td><code><?php echo esc_html($results['config_set']); ?></code></td></tr>
                        </table>
                    </div>

                    <div class="card" style="max-width: 900px; margin-top: 20px; padding: 20px;">
                        <h2>2. DKIM CNAME DNS Records</h2>
                        <table class="wp-list-table widefat fixed striped">
                            <thead><tr><th style="width: 28%;">Record Host (Short)</th><th style="width: 38%;">Fully Qualified Host (FQDN)</th><th style="width: 34%;">Target / Value</th></tr></thead>
                            <tbody>
                                <?php foreach ($results['dkim_tokens'] as $index => $token): 
                                    $idx_safe   = absint($index);
                                    $short_host = $token . '._domainkey';
                                    $fqdn_host  = $short_host . '.' . $results['domain'];
                                    $target_val = $token . '.dkim.amazonses.com';
                                ?>
                                    <tr>
                                        <td>
                                            <code id="<?php echo esc_attr('dns_short_' . $idx_safe); ?>"><?php echo esc_html($short_host); ?></code>
                                            <button type="button" class="button button-small" onclick="sflwaStpCopyText('<?php echo esc_js('dns_short_' . $idx_safe); ?>', this)">Copy</button>
                                        </td>
                                        <td>
                                            <code id="<?php echo esc_attr('dns_fqdn_' . $idx_safe); ?>"><?php echo esc_html($fqdn_host); ?></code>
                                            <button type="button" class="button button-small" onclick="sflwaStpCopyText('<?php echo esc_js('dns_fqdn_' . $idx_safe); ?>', this)">Copy</button>
                                        </td>
                                        <td>
                                            <code id="<?php echo esc_attr('dns_target_' . $idx_safe); ?>"><?php echo esc_html($target_val); ?></code>
                                            <button type="button" class="button button-small" onclick="sflwaStpCopyText('<?php echo esc_js('dns_target_' . $idx_safe); ?>', this)">Copy</button>
                                        </td>
                                    </tr>
                                <?php endforeach; ?>
                            </tbody>
                        </table>
                    </div>

                    <div class="card" style="max-width: 900px; margin-top: 20px; padding: 20px;">
                        <div style="display: flex; justify-content: space-between; align-items: center; margin-bottom: 12px;">
                            <h2 style="margin: 0;">3. WordPress Tenant Header Snippet</h2>
                            <button type="button" class="button button-small" onclick="sflwaStpCopyText('wp_snippet_code', this)">Copy Snippet</button>
                        </div>
                        <pre id="wp_snippet_code" style="background: #23282d; color: #68de7c; padding: 15px; border-radius: 4px; font-family: monospace; overflow-x: auto; margin: 0;"><?php echo esc_html($results['wp_snippet']); ?></pre>
                    </div>
                <?php endif; ?>
            <?php endif; ?>
        </div>
        <?php
    }

    /**
     * Render Tenant Statistics Page
     */
    public function sflwa_stp_render_stats_page() {
        $accounts = get_option($this->option_key, []);
        ?>
        <div class="wrap">
            <h1>Tenant Statistics & Native SES Health</h1>
            <p>Monitors sending status, assigned domain identities, configuration sets, and reputation warnings per tenant.</p>

            <?php if (empty($accounts)): ?>
                <div class="notice notice-warning"><p>No AWS Accounts configured yet.</p></div>
            <?php else: ?>
                <?php 
                uasort($accounts, function($a, $b) {
                    return strcasecmp($a['label'], $b['label']);
                });
                foreach ($accounts as $acc): 
                    $tenants_data = $this->sflwa_stp_fetch_tenant_stats($acc);
                ?>
                    <h2 style="margin-top: 30px; border-bottom: 2px solid #23282d; padding-bottom: 8px;">
                        AWS Account: <?php echo esc_html($acc['label']); ?>
                    </h2>

                    <?php if (is_wp_error($tenants_data)): ?>
                        <div class="notice notice-error"><p>Unable to fetch stats: <?php echo esc_html($tenants_data->get_error_message()); ?></p></div>
                    <?php elseif (empty($tenants_data)): ?>
                        <p><em>No active tenants found for this account.</em></p>
                    <?php else: ?>
                        <table class="wp-list-table widefat fixed striped" style="margin-top: 15px; max-width: 1100px;">
                            <thead>
                                <tr>
                                    <th style="width: 22%;">Tenant Name</th>
                                    <th style="width: 15%;">Sending Status</th>
                                    <th style="width: 28%;">Associated Domains</th>
                                    <th style="width: 20%;">Config Sets</th>
                                    <th style="width: 15%;">Reputation Warning</th>
                                </tr>
                            </thead>
                            <tbody>
                                <?php foreach ($tenants_data as $tenant): ?>
                                    <tr>
                                        <td><strong><code><?php echo esc_html($tenant['name']); ?></code></strong></td>
                                        <td>
                                            <?php if ($tenant['status'] === 'ENABLED'): ?>
                                                <span style="color: #27ae60; font-weight: bold;">● Enabled</span>
                                            <?php else: ?>
                                                <span style="color: #c0392b; font-weight: bold;">● Disabled</span>
                                            <?php endif; ?>
                                        </td>
                                        <td><code><?php echo esc_html($tenant['domains']); ?></code></td>
                                        <td><code><?php echo esc_html($tenant['config_sets']); ?></code></td>
                                        <td>
                                            <?php if ($tenant['reputation_warning'] === 'None'): ?>
                                                <span style="color: #27ae60;">None</span>
                                            <?php else: ?>
                                                <span style="color: #c0392b; font-weight: bold;"><?php echo esc_html($tenant['reputation_warning']); ?></span>
                                            <?php endif; ?>
                                        </td>
                                    </tr>
                                <?php endforeach; ?>
                            </tbody>
                        </table>
                    <?php endif; ?>
                <?php endforeach; ?>
            <?php endif; ?>
        </div>
        <?php
    }

    /**
     * Fetch Native Stats via AWS SES SDK
     */
    private function sflwa_stp_fetch_tenant_stats($account) {
        if (!class_exists('Aws\SesV2\SesV2Client')) {
            return new WP_Error('missing_sdk', 'AWS SDK PHP not loaded.');
        }

        try {
            $sesClient = new SesV2Client([
                'region'      => $this->fixed_region,
                'version'     => 'latest',
                'credentials' => [
                    'key'    => $account['access_key'],
                    'secret' => $account['secret_key'],
                ]
            ]);

            $tenants = [];
            $listResult = $sesClient->listTenants([]);
            
            if (!empty($listResult['Tenants'])) {
                foreach ($listResult['Tenants'] as $tenantItem) {
                    $tenantName = $tenantItem['TenantName'];
                    $details = $sesClient->getTenant(['TenantName' => $tenantName]);

                    $domains     = [];
                    $config_sets = [];

                    try {
                        $resourcesList = $sesClient->listTenantResources(['TenantName' => $tenantName]);
                        
                        if (!empty($resourcesList['TenantResources'])) {
                            foreach ($resourcesList['TenantResources'] as $resItem) {
                                if (isset($resItem['ResourceArn'])) {
                                    $parts   = explode('/', $resItem['ResourceArn']);
                                    $resName = end($parts);
                                    
                                    if (strpos($resItem['ResourceArn'], ':identity/') !== false) {
                                        $domains[] = $resName;
                                    } elseif (strpos($resItem['ResourceArn'], ':configuration-set/') !== false) {
                                        $config_sets[] = $resName;
                                    }
                                }
                            }
                        }
                    } catch (\Exception $e) {
                        // Resource parsing fallback
                    }

                    $tenants[] = [
                        'name'               => $tenantName,
                        'status'             => $details['SendingStatus'] ?? 'ENABLED',
                        'domains'            => !empty($domains) ? implode(', ', $domains) : 'None',
                        'config_sets'        => !empty($config_sets) ? implode(', ', $config_sets) : 'None',
                        'reputation_warning' => empty($details['ReputationOptions']['ReputationImpactWarnings']) ? 'None' : implode(', ', $details['ReputationOptions']['ReputationImpactWarnings']),
                    ];
                }
            }
            return $tenants;

        } catch (AwsException $e) {
            return new WP_Error('aws_error', $e->getAwsErrorMessage() ?: $e->getMessage());
        } catch (\Exception $e) {
            return new WP_Error('general_error', $e->getMessage());
        }
    }

    /**
     * AWS Execution Engine
     */
    private function sflwa_stp_execute_aws_provision($account, $domain_input) {
        if (!class_exists('Aws\SesV2\SesV2Client')) {
            return new WP_Error('missing_sdk', 'AWS SDK PHP autoloader not found in vendor directory.');
        }

        try {
            $credentials = [
                'region'      => $this->fixed_region,
                'version'     => 'latest',
                'credentials' => [
                    'key'    => $account['access_key'],
                    'secret' => $account['secret_key'],
                ]
            ];

            $sesClient = new SesV2Client($credentials);
            $iamClient = new IamClient($credentials);
            $stsClient = new StsClient($credentials);

            $identity       = $stsClient->getCallerIdentity([]);
            $aws_account_id = $identity['Account'];

            $clean_domain = strtolower(preg_replace('/^www\./', '', $domain_input));
            $name_part    = explode('.', $clean_domain)[0];
            $tenant_name  = str_replace(' ', '-', ucwords(str_replace('-', ' ', $name_part)));
            $iam_user     = "ses-user-" . strtolower($name_part);

            $sesClient->createEmailIdentity(['EmailIdentity' => $clean_domain]);
            $sesClient->createTenant(['TenantName' => $tenant_name]);

            $sesClient->createTenantResourceAssociation([
                'TenantName'  => $tenant_name,
                'ResourceArn' => "arn:aws:ses:{$this->fixed_region}:{$aws_account_id}:identity/{$clean_domain}",
            ]);

            $sesClient->createTenantResourceAssociation([
                'TenantName'  => $tenant_name,
                'ResourceArn' => "arn:aws:ses:{$this->fixed_region}:{$aws_account_id}:configuration-set/{$account['config_set']}",
            ]);

            $iamClient->createUser(['UserName' => $iam_user]);
            
            // Attach managed AmazonSESFullAccess policy
            $iamClient->attachUserPolicy([
                'UserName'  => $iam_user,
                'PolicyArn' => 'arn:aws:iam::aws:policy/AmazonSESFullAccess',
            ]);

            $iamClient->addUserToGroup([
                'GroupName' => $this->fixed_iam_group,
                'UserName'  => $iam_user,
            ]);

            $keyResult = $iamClient->createAccessKey(['UserName' => $iam_user]);
            $access_key_id = $keyResult['AccessKey']['AccessKeyId'];
            $secret_key    = $keyResult['AccessKey']['SecretAccessKey'];

            $identityResult = $sesClient->getEmailIdentity(['EmailIdentity' => $clean_domain]);
            $dkim_tokens = $identityResult['DkimAttributes']['Tokens'] ?? [];

            $wp_snippet  = "// Inject X-SES-TENANT header for {$clean_domain}\n";
            $wp_snippet .= "add_filter('wp_mail', function(\$args) {\n";
            $wp_snippet .= "    if (!isset(\$args['headers']) || empty(\$args['headers'])) {\n";
            $wp_snippet .= "        \$args['headers'] = [];\n";
            $wp_snippet .= "    } elseif (is_string(\$args['headers'])) {\n";
            $wp_snippet .= "        \$args['headers'] = explode(\"\\n\", \$args['headers']);\n";
            $wp_snippet .= "    }\n\n";
            $wp_snippet .= "    \$args['headers'][] = 'X-SES-TENANT: " . $tenant_name . "';\n";
            $wp_snippet .= "    return \$args;\n";
            $wp_snippet .= "});";

            return [
                'tenant_name'   => $tenant_name,
                'domain'        => $clean_domain,
                'iam_user'      => $iam_user,
                'access_key_id' => $access_key_id,
                'secret_key'    => $secret_key,
                'config_set'    => $account['config_set'],
                'dkim_tokens'   => $dkim_tokens,
                'wp_snippet'    => $wp_snippet,
            ];

        } catch (AwsException $e) {
            return new WP_Error('aws_error', $e->getAwsErrorMessage() ?: $e->getMessage());
        } catch (\Exception $e) {
            return new WP_Error('general_error', $e->getMessage());
        }
    }
}

new SFLWA_SES_Tenant_Provisioner();
