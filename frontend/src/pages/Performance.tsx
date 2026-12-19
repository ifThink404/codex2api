import { useTranslation } from 'react-i18next'
import PageHeader from '../components/PageHeader'
import OpsTabs from '../components/OpsTabs'
import PerformanceMonitor from '../components/PerformanceMonitor'

export default function Performance() {
  const { t } = useTranslation()
  return <>
    <PageHeader title={t('ops.title')} />
    <OpsTabs />
    <PerformanceMonitor />
  </>
}
