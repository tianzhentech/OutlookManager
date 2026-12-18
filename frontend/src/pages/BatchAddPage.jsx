import { useMemo, useState } from 'react';
import { CloudUploadOutlined, CopyOutlined, ExperimentOutlined, FileTextOutlined, RollbackOutlined } from '@ant-design/icons';
import { ProCard } from '@ant-design/pro-components';
import { App, Button, Input, Progress, Select, Space, Table, Tag, Typography } from 'antd';
import { apiRequest } from '../api.js';
import { parseBatchAccountLine } from '../utils.js';

const sampleData = `example1@outlook.com----password1----refresh_token_here_1----client_id_here_1
example2@outlook.com----password2----client_id_here_2----refresh_token_here_2
example3@outlook.com----password3----refresh_token_here_3----client_id_here_3`;

const authModeOptions = [
  { label: 'auto（自动识别）', value: 'auto' },
  { label: 'imap', value: 'imap' },
  { label: 'graph', value: 'graph' },
];

export function BatchAddPage({ onDone }) {
  const { message } = App.useApp();
  const [text, setText] = useState('');
  const [authMode, setAuthMode] = useState('auto');
  const [running, setRunning] = useState(false);
  const [current, setCurrent] = useState(0);
  const [results, setResults] = useState([]);
  const [quickLinksText, setQuickLinksText] = useState('');

  const lines = useMemo(() => text.split('\n').map((line) => line.trim()).filter(Boolean), [text]);
  const percent = lines.length ? Math.round((current / lines.length) * 100) : 0;

  const validate = () => {
    if (!lines.length) {
      message.warning('请先输入账户信息');
      return;
    }

    const parsed = lines.map((line, index) => ({ index: index + 1, ...parseBatchAccountLine(line) }));
    const invalid = parsed.filter((item) => !item.ok);
    if (!invalid.length) {
      const clientRefreshCount = parsed.filter((item) => item.format === 'client-refresh').length;
      message.success(`格式验证通过：${parsed.length} 个账户，客户端ID在前 ${clientRefreshCount} 个`);
    } else {
      message.error(`发现 ${invalid.length} 行格式错误：第 ${invalid.map((item) => item.index).join(', ')} 行`);
    }
  };

  const copyText = async (value, successText) => {
    const text = String(value || '').trim();
    if (!text) {
      message.warning('没有可复制的快捷链接');
      return;
    }
    try {
      await navigator.clipboard.writeText(text);
      message.success(successText || '快捷链接已复制');
    } catch (_error) {
      message.error('复制失败，请手动选择链接');
    }
  };

  const runBatch = async () => {
    if (!lines.length) {
      message.warning('请输入账户信息');
      return;
    }

    const parsed = lines.map((line, index) => ({ index: index + 1, ...parseBatchAccountLine(line) }));
    const invalid = parsed.filter((item) => !item.ok);
    if (invalid.length) {
      message.error(`发现 ${invalid.length} 行格式错误：第 ${invalid.map((item) => item.index).join(', ')} 行`);
      return;
    }

    setRunning(true);
    setCurrent(0);
    setResults([]);
    setQuickLinksText('');
    try {
      const payload = await apiRequest('/accounts/import', {
        method: 'POST',
        body: JSON.stringify({
          text,
          auth_mode: authMode,
        }),
      });
      const nextResults = (payload.results || []).map((item, index) => ({
        key: `${item.email_id || 'row'}-${index}`,
        email: item.email_id,
        status: item.ok ? 'success' : 'error',
        message: item.message,
        quickLink: item.quick_link || '',
      }));
      setResults(nextResults);
      setQuickLinksText(payload.quick_links_text || nextResults.map((item) => item.quickLink).filter(Boolean).join('\n'));
      setCurrent(lines.length);
      const successCount = payload.success_count ?? nextResults.filter((item) => item.status === 'success').length;
      const failCount = payload.failure_count ?? nextResults.length - successCount;
      if (successCount) {
        message.success(`添加完成：成功 ${successCount}，失败 ${failCount}`);
      } else {
        message.error('所有账户添加失败，请检查凭证');
      }
    } catch (error) {
      message.error(`导入失败：${error.message}`);
    } finally {
      setRunning(false);
    }
  };

  return (
    <Space direction="vertical" size={16} className="full-width">
      <ProCard bordered className="form-shell">
        <Space direction="vertical" size={16} className="full-width">
          <Typography.Title level={4}>添加账户</Typography.Title>
          <Typography.Paragraph type="secondary">
            每行一个账户，单行和多行都可以。支持两种格式：邮箱----密码----刷新令牌----客户端ID，或 邮箱----密码----客户端ID----刷新令牌。导入成功后会直接给出
            /key=&lt;key&gt;?MailPWD=&lt;邮箱密码&gt; 快捷链接。
          </Typography.Paragraph>
          <Space direction="vertical" size={6} className="full-width">
            <Typography.Text strong>认证模式</Typography.Text>
            <Select value={authMode} options={authModeOptions} onChange={setAuthMode} style={{ maxWidth: 280 }} />
          </Space>
          <Space direction="vertical" size={6} className="full-width">
            <Typography.Text strong>账户数据</Typography.Text>
            <Input.TextArea rows={12} value={text} onChange={(event) => setText(event.target.value)} placeholder={sampleData} />
          </Space>
          <div className="form-actions">
            <Space wrap>
              <Button icon={<FileTextOutlined />} onClick={() => setText(sampleData)}>
                填入示例
              </Button>
              <Button icon={<ExperimentOutlined />} onClick={validate}>
                验证格式
              </Button>
              <Button type="primary" icon={<CloudUploadOutlined />} loading={running} onClick={runBatch}>
                开始添加
              </Button>
              <Button icon={<RollbackOutlined />} onClick={onDone}>
                返回列表
              </Button>
            </Space>
          </div>
        </Space>
      </ProCard>
      {running || results.length ? (
        <ProCard bordered>
          <Space direction="vertical" size={12} className="full-width">
            <Progress percent={percent} status={running ? 'active' : 'normal'} />
            <Typography.Text type="secondary">
              已处理 {current} / {lines.length}
            </Typography.Text>
            {quickLinksText ? (
              <Space direction="vertical" size={8} className="full-width">
                <Space wrap>
                  <Typography.Text strong>快捷链接</Typography.Text>
                  <Button icon={<CopyOutlined />} onClick={() => copyText(quickLinksText, '已复制全部快捷链接')}>
                    一键复制全部快捷链接
                  </Button>
                </Space>
                <Input.TextArea className="quick-link-text" readOnly value={quickLinksText} autoSize={{ minRows: 3, maxRows: 8 }} />
              </Space>
            ) : null}
            <Table
              size="small"
              rowKey="key"
              dataSource={results}
              pagination={{ pageSize: 8 }}
              scroll={{ x: 760 }}
              columns={[
                { title: '邮箱', dataIndex: 'email', width: 220 },
                {
                  title: '结果',
                  dataIndex: 'status',
                  width: 90,
                  render: (status) =>
                    status === 'success' ? <Tag color="success">成功</Tag> : <Tag color="error">失败</Tag>,
                },
                {
                  title: '快捷链接',
                  dataIndex: 'quickLink',
                  render: (value) =>
                    value ? (
                      <Typography.Paragraph className="quick-link-text" ellipsis={{ rows: 2, tooltip: value }} copyable={{ text: value }}>
                        {value}
                      </Typography.Paragraph>
                    ) : (
                      <Typography.Text type="secondary">无</Typography.Text>
                    ),
                },
                { title: '说明', dataIndex: 'message', width: 220 },
                {
                  title: '操作',
                  width: 110,
                  render: (_, row) =>
                    row.quickLink ? (
                      <Button size="small" icon={<CopyOutlined />} onClick={() => copyText(row.quickLink, '快捷链接已复制')}>
                        复制
                      </Button>
                    ) : null,
                },
              ]}
            />
          </Space>
        </ProCard>
      ) : null}
    </Space>
  );
}
