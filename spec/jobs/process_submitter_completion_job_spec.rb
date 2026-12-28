# frozen_string_literal: true

RSpec.describe ProcessSubmitterCompletionJob do
  let(:account) { create(:account) }
  let(:user) { create(:user, account:) }
  let(:template) { create(:template, account:, author: user) }
  let(:submission) { create(:submission, template:, created_by_user: user) }
  let(:submitter) { create(:submitter, submission:, uuid: SecureRandom.uuid, completed_at: Time.current) }

  before do
    create(:encrypted_config, key: EncryptedConfig::ESIGN_CERTS_KEY,
                              value: GenerateCertificate.call.transform_values(&:to_pem))
  end

  describe '#perform' do
    it 'creates a completed submitter' do
      expect do
        described_class.new.perform('submitter_id' => submitter.id)
      end.to change(CompletedSubmitter, :count).by(1)

      completed_submitter = CompletedSubmitter.last
      submitter.reload

      expect(completed_submitter.submitter_id).to eq(submitter.id)
      expect(completed_submitter.submission_id).to eq(submitter.submission_id)
      expect(completed_submitter.account_id).to eq(submitter.submission.account_id)
      expect(completed_submitter.template_id).to eq(submitter.submission.template_id)
      expect(completed_submitter.source).to eq(submitter.submission.source)
    end

    it 'creates a completed document' do
      expect do
        described_class.new.perform('submitter_id' => submitter.id)
      end.to change(CompletedDocument, :count).by(1)

      completed_document = CompletedDocument.last

      expect(completed_document.submitter_id).to eq(submitter.id)
      expect(completed_document.sha256).to be_present
      expect(completed_document.sha256).to eq(submitter.documents.first.metadata['sha256'])
    end

    it 'raises an error if the submitter is not found' do
      expect do
        described_class.new.perform('submitter_id' => 'invalid_id')
      end.to raise_error(ActiveRecord::RecordNotFound)
    end

    context 'with completed notification emails' do
      let(:mail) { instance_double(ActionMailer::MessageDelivery, deliver_later!: true) }

      before do
        account.update!(tpms_admin_id: '1179')
        allow(SubmitterMailer).to receive(:completed_email).and_return(mail)
      end

      it 'sends to the template author and the template BCC address' do
        template.update!(preferences: { 'bcc_completed' => 'records@example.com' })

        described_class.new.perform('submitter_id' => submitter.id)

        expect(SubmitterMailer).to have_received(:completed_email).with(submitter, user).once
        expect(SubmitterMailer).to have_received(:completed_email).with(submitter, user, to: 'records@example.com').once
      end

      it 'sends only to the account BCC address when the author turned notifications off' do
        create(:account_config, account:, key: AccountConfig::BCC_EMAILS, value: 'records@example.com')
        UserConfig.create!(user:, key: UserConfig::RECEIVE_COMPLETED_EMAIL, value: false)

        described_class.new.perform('submitter_id' => submitter.id)

        expect(SubmitterMailer).to have_received(:completed_email).once
        expect(SubmitterMailer).to have_received(:completed_email).with(submitter, user, to: 'records@example.com')
      end

      it 'ignores BCC addresses for other TPMS admins' do
        account.update!(tpms_admin_id: '1181')
        template.update!(preferences: { 'bcc_completed' => 'records@example.com' })

        described_class.new.perform('submitter_id' => submitter.id)

        expect(SubmitterMailer).to have_received(:completed_email).once
        expect(SubmitterMailer).to have_received(:completed_email).with(submitter, user)
      end

      it 'does not send a duplicate when the BCC address is the author' do
        template.update!(preferences: { 'bcc_completed' => user.email })

        described_class.new.perform('submitter_id' => submitter.id)

        expect(SubmitterMailer).to have_received(:completed_email).once
      end
    end
  end
end
